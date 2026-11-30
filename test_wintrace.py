import struct

from capture import read_capture
from wintrace import convert_events


def test_etw_internal_types_are_not_h4_types(tmp_path):
    def acl(pdu):
        data = struct.pack('<HH', len(pdu), 6) + pdu
        return (struct.pack('<HH', 0x2000, len(data)) + data).hex()
    def event(kind, data):
        return dict(time='2026-11-30T09:00:00.0000000Z',
                    fields=dict(BIP_Type=str(kind), BIP_Data=data))
    events = [event(4, acl(bytes.fromhex('01030009100507'))),
              event(3, acl(bytes.fromhex('02030009100000'))),
              event(2, '080400000001')]
    output = tmp_path/'converted.btsnoop'
    assert convert_events(events, output) == 3
    report = read_capture(output)
    item = report['sessions'][0]
    assert [e['direction'] for e in item['events']] == ['TX', 'RX']
    assert item['code'] == 'ENCRYPTION_OBSERVED'
