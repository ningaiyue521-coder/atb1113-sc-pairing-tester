"""Capture BTHPORT HCI with temporary full-packet logging and exact restoration."""
from __future__ import annotations

import json
import re
import struct
import subprocess
import uuid
from datetime import datetime
from pathlib import Path

from capture import TZ, read_capture

ROOT = Path(__file__).resolve().parent
PROVIDER = '{8A1F9517-3A8C-4A9E-A018-4F17A200F277}'


def convert_events(events, output):
    # Windows internal BIP types, documented in the Wireshark ETW reader:
    # 1=command TX, 2=event RX, 3=ACL RX, 4=ACL TX. H4 has different values.
    mapping = {1: (1, 0), 2: (4, 1), 3: (2, 1), 4: (2, 0)}
    result = bytearray(b'btsnoop\0' + struct.pack('>II', 1, 1002))
    kept = 0
    for event in events:
        fields = event['fields']
        if 'BIP_Type' not in fields or 'BIP_Data' not in fields:
            continue
        value = fields['BIP_Type']
        kind = int(value, 16 if str(value).lower().startswith('0x') else 10)
        if kind not in mapping:
            continue
        hex_data = re.sub(r'\s+', '', fields['BIP_Data'])
        try:
            raw = bytes.fromhex(hex_data)
        except ValueError:
            continue
        h4_type, direction = mapping[kind]
        payload = bytes([h4_type]) + raw
        timestamp = datetime.fromisoformat(event['time'].replace('Z', '+00:00')).timestamp()
        stamp = round(timestamp * 1e6) + 0x00DCDDB30F2F8000
        result.extend(struct.pack('>IIIIQ', len(payload), len(payload), direction, 0, stamp))
        result.extend(payload)
        kept += 1
    Path(output).write_bytes(result)
    return kept


class HciTrace:
    def __init__(self, emit=print):
        self.emit = emit
        self.name = 'ATB1113_SC_' + uuid.uuid4().hex[:10]
        directory = ROOT / 'reports' / 'hci'
        directory.mkdir(parents=True, exist_ok=True)
        self.base = directory / datetime.now(TZ).strftime('%Y%m%d_%H%M%S_%f')
        self.etl = self.base.with_suffix('.etl')
        self.active = False
        self.created = False
        self.logging_guard = None
        self.full_logging = False

    @staticmethod
    def run(*arguments):
        result = subprocess.run(arguments, capture_output=True, text=True,
                                errors='replace', timeout=25,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode:
            raise RuntimeError(' '.join(arguments[:3]) + ': ' + (result.stdout + result.stderr).strip())
        return result.stdout

    def start(self):
        try:
            from fullpacket import FullPacketLogging
            self.logging_guard = FullPacketLogging()
            self.logging_guard.enable()
            self.full_logging = True
            self.emit('完整 HCI 日志已临时开启，测试结束后恢复原设置。')
            self.run('logman.exe', 'create', 'trace', self.name,
                     '-o', str(self.etl), '-p', PROVIDER, '0xffffffffffffffff', '4',
                     '-nb', '16', '64', '-bs', '64', '-f', 'bincirc', '-max', '32')
            self.created = True
            self.run('logman.exe', 'start', self.name)
            self.active = True
            self.emit('Windows HCI 底层跟踪已开始。')
            return True
        except Exception as error:
            self.emit(f'HCI 跟踪未开启：{error}')
            self.cleanup()
            return False

    def cleanup(self):
        errors = []
        if self.active:
            try:
                self.run('logman.exe', 'stop', self.name)
            except Exception as error:
                errors.append(str(error))
            finally:
                self.active = False
        if self.created:
            try:
                self.run('logman.exe', 'delete', self.name)
            except Exception as error:
                errors.append(str(error))
            finally:
                self.created = False
        if self.logging_guard is not None:
            try:
                self.logging_guard.close()
                self.emit('完整日志开关已恢复为测试前的值。')
            except Exception as error:
                errors.append('日志设置恢复失败：' + str(error))
            finally:
                self.logging_guard = None
        if errors:
            raise RuntimeError('; '.join(errors))

    def finish(self):
        self.cleanup()
        candidates = sorted(self.etl.parent.glob(self.base.name + '*.etl'))
        if not candidates:
            return dict(status='NO_ETL')
        actual = candidates[0]
        raw_json = self.base.with_suffix('.events.json')
        self.run('powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                 str(ROOT / 'decode_etw.ps1'), '-TraceFile', str(actual), '-OutputFile', str(raw_json))
        events = json.loads(raw_json.read_text(encoding='utf-8-sig'))
        capture_file = self.base.with_suffix('.btsnoop')
        count = convert_events(events, capture_file)
        analysis = read_capture(capture_file)
        analysis['evidence'] = 'WINDOWS_ETW_HCI'
        analysis['warnings'].append('Windows_ETW_capture_completeness_requires_review')
        analysis_path = self.base.with_suffix('.analysis.json')
        analysis_path.write_text(json.dumps(analysis, ensure_ascii=False, indent=2), encoding='utf-8')
        self.emit(f'HCI 跟踪已保存：{count} 个原始 HCI 报文。')
        return dict(status='CAPTURED' if count else 'NO_RAW_EVENTS', etl=str(actual),
                    btsnoop=str(capture_file), events=count, analysis=str(analysis_path),
                    full_logging_requested=self.full_logging,
                    logging_settings_restored=self.logging_guard is None,
                    note='临时开启完整报文日志后已恢复原值；未改驱动、SMP/SSP调试密钥。仍需核查抓包完整性。')
