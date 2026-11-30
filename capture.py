"""Read btsnoop HCI captures; report observations, never infer chip internals."""
from __future__ import annotations

import struct
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

TZ = timezone(timedelta(hours=8))
SMP_NAMES = {1: 'Pairing Request', 2: 'Pairing Response', 3: 'Pairing Confirm',
             4: 'Pairing Random', 5: 'Pairing Failed', 6: 'Encryption Information',
             7: 'Central Identification', 8: 'Identity Information',
             9: 'Identity Address', 10: 'Signing Information', 11: 'Security Request',
             12: 'Pairing Public Key', 13: 'DHKey Check', 14: 'Keypress Notification'}


def now_text():
    return datetime.now(TZ).isoformat(timespec='milliseconds')


def public_key_valid(payload):
    if len(payload) != 65 or payload[0] != 12:
        return False
    x = int.from_bytes(payload[1:33], 'little')
    y = int.from_bytes(payload[33:65], 'little')
    p = int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16)
    b = int('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16)
    return x < p and y < p and (y*y - x*x*x + 3*x - b) % p == 0


def smp_summary(payload, direction, seconds):
    if not payload:
        raise ValueError('Empty SMP PDU')
    result = dict(time=round(seconds, 6), direction=direction, opcode=payload[0],
                  name=SMP_NAMES.get(payload[0], 'Unknown SMP'), length=len(payload))
    if payload[0] in (1, 2):
        if len(payload) != 7:
            result['malformed'] = True
        else:
            result.update(io=payload[1], oob=payload[2], auth=payload[3],
                          sc=bool(payload[3] & 8), key_size=payload[4],
                          initiator_keys=payload[5], responder_keys=payload[6])
    elif payload[0] == 12:
        result['valid_p256'] = public_key_valid(payload)
    elif payload[0] == 5 and len(payload) >= 2:
        result['reason'] = payload[1]
    return result


def classify(events, encrypted=False, mode='CAPTURE'):
    request = next((e for e in events if e['opcode'] == 1), None)
    response = next((e for e in events if e['opcode'] == 2), None)
    if encrypted:
        return 'ENCRYPTION_OBSERVED', '观察到链路加密成功；是否完成绑定保存需结合配对结果。'
    if any(e.get('malformed') for e in events):
        return 'MALFORMED_SMP', '发现长度异常的 SMP 报文，不能按完整握手判断。'
    if any(e['opcode'] == 5 for e in events):
        return 'PAIRING_FAILED_PDU', '观察到 SMP Pairing Failed，见报文原因码。'
    if request and response and request.get('sc') and response.get('sc'):
        initiator_dir = request['direction']
        sent = any(e['opcode'] == 12 and e['direction'] == initiator_dir for e in events)
        replied = any(e['opcode'] == 12 and e['direction'] != initiator_dir for e in events)
        if sent and not replied:
            return 'SC_PEER_PUBLIC_KEY_MISSING', '双方协商 SC，发起方已发公钥，未观察到响应方公钥。不能由此确定芯片内部原因。'
        if sent and replied:
            return 'SC_PUBLIC_KEYS_EXCHANGED', '双方公钥均已交换，尚未观察到链路加密成功。'
        return 'SC_BEFORE_PUBLIC_KEY', '已协商 SC，尚未观察到发起方公钥。'
    if request and response:
        return 'LEGACY_NEGOTIATED', '协商为 Legacy；需继续检查认证和加密结果。'
    return 'INCOMPLETE', '配对记录不足，不能判断完整结果。'


def read_capture(path):
    path = Path(path)
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as archive:
            candidates = [i for i in archive.infolist() if i.filename.lower().endswith(('.btsnoop', '.log'))]
            candidates = [i for i in candidates if not i.is_dir()]
            if len(candidates) != 1:
                raise ValueError('ZIP 中需恰好有一个 btsnoop 文件，请直接选择目标抓包。')
            if candidates[0].file_size > 128 * 1024 * 1024:
                raise ValueError('抓包超过 128 MiB，请裁剪后重试。')
            return analyze_bytes(archive.read(candidates[0]), str(path) + ':' + candidates[0].filename)
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError('抓包超过 128 MiB，请裁剪后重试。')
    return analyze_bytes(path.read_bytes(), str(path))


def analyze_bytes(raw, source='memory'):
    if len(raw) < 16 or raw[:8] != b'btsnoop\0':
        raise ValueError('不是 btsnoop 文件。')
    version, linktype = struct.unpack_from('>II', raw, 8)
    if version != 1 or linktype not in (1002, 2001):
        raise ValueError(f'暂不支持 btsnoop version={version}, linktype={linktype}；支持 H4 和 Linux monitor。')
    report = dict(source=source, generated=now_text(), evidence='CAPTURE',
                  linktype=linktype, records=0, truncated=0, warnings=[], sessions=[])
    active, fragments = {}, {}
    frame, offset = 0, 16

    def session(index, handle, seconds):
        key = (index, handle)
        if key not in active:
            item = dict(index=index, handle=handle, peer='unknown',
                        start=seconds, events=[], encrypted=False, disconnect=None)
            report['sessions'].append(item)
            active[key] = item
        return active[key]

    while offset < len(raw):
        if offset + 24 > len(raw):
            raise ValueError(f'记录头截断，offset={offset}')
        original, included, flags, drops, stamp = struct.unpack_from('>IIIIQ', raw, offset)
        offset += 24
        if included > original or offset + included > len(raw):
            raise ValueError(f'记录长度无效或文件截断，offset={offset}')
        data = raw[offset:offset+included]
        offset += included
        report['records'] += 1
        report['truncated'] += included != original
        if drops and 'capture_reports_drops' not in report['warnings']:
            report['warnings'].append('capture_reports_drops')
        seconds = (stamp - 0x00DCDDB30F2F8000) / 1e6
        if linktype == 2001:
            index, opcode = flags >> 16, flags & 0xffff
        else:
            if not data:
                continue
            index, packet_type = 0, data[0]
            opcode = {1: 2, 4: 3}.get(packet_type, 5 if flags & 1 else 4) if packet_type in (1, 2, 4) else -1
            data = data[1:]
        if opcode not in (2, 3, 4, 5, 6, 7):
            continue
        frame += 1
        if opcode == 3 and len(data) >= 2:
            event = data[0]
            if event == 0x3e and len(data) >= 14 and data[2] in (1, 10) and data[3] == 0:
                handle = int.from_bytes(data[4:6], 'little')
                active.pop((index, handle), None)
                fragments.pop((index, handle, 'TX'), None)
                fragments.pop((index, handle, 'RX'), None)
                item = session(index, handle, seconds)
                item.update(peer=':'.join(f'{v:02X}' for v in data[8:14][::-1]),
                            role='central' if data[6] == 0 else 'peripheral', connection_frame=frame)
            elif event == 5 and len(data) >= 6:
                handle = int.from_bytes(data[3:5], 'little')
                item = session(index, handle, seconds)
                item['disconnect'] = dict(time=seconds, reason=data[5], frame=frame)
                active.pop((index, handle), None)
            elif event in (8, 0x59) and len(data) >= 6:
                handle = int.from_bytes(data[3:5], 'little')
                item = session(index, handle, seconds)
                if data[2] == 0 and data[5] != 0:
                    item['encrypted'] = True
                    item['encryption_frame'] = frame
            continue
        if opcode not in (4, 5) or len(data) < 4:
            continue
        handle_flags, acl_size = struct.unpack_from('<HH', data)
        if len(data) - 4 != acl_size:
            report['warnings'].append(f'acl_length_mismatch_frame_{frame}')
            continue
        handle, pb = handle_flags & 0xfff, (handle_flags >> 12) & 3
        direction = 'TX' if opcode == 4 else 'RX'
        key = index, handle, direction
        if pb == 1:
            if key not in fragments:
                report['warnings'].append(f'orphan_acl_fragment_frame_{frame}')
                continue
            fragments[key]['data'].extend(data[4:])
        elif pb in (0, 2, 3):
            if len(data) < 8:
                report['warnings'].append(f'short_l2cap_header_frame_{frame}')
                continue
            size, cid = struct.unpack_from('<HH', data, 4)
            fragments[key] = dict(size=size, cid=cid, data=bytearray(data[8:]), frame=frame, time=seconds)
        fragment = fragments.get(key)
        if not fragment or len(fragment['data']) < fragment['size']:
            continue
        fragments.pop(key)
        if len(fragment['data']) != fragment['size']:
            report['warnings'].append(f'l2cap_length_mismatch_frame_{frame}')
            continue
        if fragment['cid'] == 6 and fragment['data']:
            item = session(index, handle, fragment['time'])
            summary = smp_summary(bytes(fragment['data']), direction, fragment['time'])
            summary['frame'] = fragment['frame']
            item['events'].append(summary)
    if fragments:
        report['warnings'].append('unfinished_acl_fragments')
    report['hci_frames'] = frame
    for item in report['sessions']:
        item['code'], item['conclusion'] = classify(item['events'], item['encrypted'])
        for event in item['events']:
            event['local_time'] = datetime.fromtimestamp(event['time'], TZ).isoformat(timespec='milliseconds')
        if item['disconnect'] and item['events']:
            item['seconds_from_last_smp_to_disconnect'] = round(item['disconnect']['time'] - item['events'][-1]['time'], 6)
    return report


def report_text(report):
    lines = [f"证据类型：{report.get('evidence', 'UNKNOWN')}", f"来源：{report.get('source', '')}"]
    if 'records' in report:
        lines.append(f"记录 {report['records']}，HCI 帧 {report['hci_frames']}，截短记录 {report['truncated']}")
    for item in report.get('sessions', []):
        if not item.get('events'):
            continue
        lines += ['', f"设备 {item.get('peer', 'virtual')} / handle {item.get('handle', 0)}", item['conclusion']]
        for e in item['events']:
            detail = f"SC={e['sc']} auth=0x{e['auth']:02X}" if 'sc' in e else ''
            if 'valid_p256' in e:
                detail = f"P-256 合法={e['valid_p256']}"
            if 'reason' in e:
                detail = f"reason=0x{e['reason']:02X}"
            lines.append(f"{e.get('local_time', e['time'])}  {e['direction']}  {e['name']}  {detail}")
        if item.get('disconnect'):
            lines.append(f"断开 reason=0x{item['disconnect']['reason']:02X}")
    if report.get('warnings'):
        lines.append('抓包注意项：' + ', '.join(report['warnings']))
    lines += ['', '模拟不是实板验证；主机未收到公钥不等于已确定芯片内部故障。',
              'Windows 配对接口的成功不能单独证明使用了 SC，需要底层抓包确认。']
    return '\n'.join(lines)
