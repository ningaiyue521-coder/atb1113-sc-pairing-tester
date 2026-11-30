import asyncio
import os
import struct
from pathlib import Path

import pytest

from capture import analyze_bytes, classify, read_capture
from engine import simulate


def snoop(records, kind=2001):
    result = b'btsnoop\0' + struct.pack('>II', 1, kind)
    for opcode, data in records:
        result += struct.pack('>IIIIQ', len(data), len(data), opcode, 0, 63964000960000000)
        result += data
    return result


def acl(payload, cid=6, handle=0, pb=2, full_size=None):
    body = struct.pack('<HH', len(payload) if full_size is None else full_size, cid) + payload
    return struct.pack('<HH', handle | pb << 12, len(body)) + body


def test_customer_capture_observation():
    configured = os.environ.get('SC_TEST_CAPTURE')
    if not configured:
        pytest.skip('SC_TEST_CAPTURE is not configured')
    path = Path(configured)
    if not path.exists():
        pytest.skip('customer capture not on this host')
    report = read_capture(path)
    sessions = [s for s in report['sessions'] if s['events']]
    assert report['records'] > 0
    assert report['hci_frames'] > 0
    assert len(sessions) == 1
    item = sessions[0]
    assert item['peer'] != 'unknown'
    assert [e['opcode'] for e in item['events']] == [1, 2, 12]
    assert item['events'][2]['valid_p256'] is True
    assert item['code'] == 'SC_PEER_PUBLIC_KEY_MISSING'
    assert item['disconnect']['reason'] == 0x13
    assert not report['warnings']


def test_fragmented_public_key_is_reassembled():
    public_key = b'\x0c' + bytes(64)
    tail = public_key[20:]
    report = analyze_bytes(snoop([
        (4, acl(bytes.fromhex('01030009100507'))),
        (5, acl(bytes.fromhex('02030009100000'))),
        (4, acl(public_key[:20], full_size=65)),
        (4, struct.pack('<HH', 1 << 12, len(tail)) + tail),
    ]))
    item = report['sessions'][0]
    assert len(item['events']) == 3
    assert item['events'][2]['length'] == 65
    assert item['events'][2]['valid_p256'] is False
    assert item['code'] == 'SC_PEER_PUBLIC_KEY_MISSING'
    assert not report['warnings']


def test_h4_capture_direction_and_encryption():
    report = analyze_bytes(snoop([
        (0, b'\x02' + acl(bytes.fromhex('01030009100507'))),
        (1, b'\x02' + acl(bytes.fromhex('02030001100101'))),
        (1, bytes.fromhex('04080400000001')),
    ], 1002))
    item = report['sessions'][0]
    assert [e['direction'] for e in item['events']] == ['TX', 'RX']
    assert item['code'] == 'ENCRYPTION_OBSERVED'


def test_handle_reuse_does_not_merge_connections():
    connection = bytes.fromhex('3e13010000000000') + bytes.fromhex('010203040506') + bytes(7)
    report = analyze_bytes(snoop([
        (3, connection), (4, acl(bytes.fromhex('01030009100507'))),
        (3, bytes.fromhex('050400000013')),
        (3, connection), (4, acl(bytes.fromhex('01030001100507'))),
    ]))
    assert len(report['sessions']) == 2
    assert report['sessions'][0]['events'][0]['sc'] is True
    assert report['sessions'][1]['events'][0]['sc'] is False


def test_file_truncation_is_not_a_missing_response_diagnosis():
    raw = snoop([(4, acl(bytes.fromhex('01030009100507')))])
    with pytest.raises(ValueError):
        analyze_bytes(raw[:-1])


def test_malformed_response_not_claimed_as_legacy():
    report = analyze_bytes(snoop([(4, acl(b'\x01\x03')), (5, acl(b'\x02'))]))
    assert report['sessions'][0]['code'] == 'MALFORMED_SMP'


@pytest.mark.parametrize('scenario, expected, complete', [
    ('sc_ok', 'ENCRYPTION_OBSERVED', True),
    ('sc_silent', 'SC_PEER_PUBLIC_KEY_MISSING', False),
    ('legacy', 'ENCRYPTION_OBSERVED', True),
])
def test_actual_smp_stack_scenarios(scenario, expected, complete):
    report = asyncio.run(simulate(scenario, timeout=.25, emit=lambda _: None))
    item = report['sessions'][0]
    assert report['evidence'] == 'SIMULATION'
    assert item['code'] == expected
    assert (report['outcome'] == 'PAIRING_COMPLETE') is complete
    if scenario == 'sc_silent':
        assert [e['opcode'] for e in item['events']] == [1, 2, 12]
    if scenario == 'legacy':
        assert next(e for e in item['events'] if e['opcode'] == 2)['sc'] is False
        assert not any(e['opcode'] == 12 for e in item['events'])
