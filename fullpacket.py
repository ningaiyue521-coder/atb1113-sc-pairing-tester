"""Temporarily enable payload logging, then restore the exact previous values.

Only logging controls are changed. SMP/SSP debug key settings are never touched.
"""
from __future__ import annotations

import ctypes
import json
import winreg
from pathlib import Path

KEY = r'SYSTEM\CurrentControlSet\Services\BthPort\Parameters'
VALUES = {'MaxEtwBytes': 1024, 'EtwDropLargeEvents': 0, 'EtwLogSensitiveData': 1}
BACKUP = Path(__file__).resolve().parent / 'reports' / 'hci' / 'full_logging_restore.json'


def snapshot():
    result = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY) as key:
        for name in VALUES:
            try:
                value, kind = winreg.QueryValueEx(key, name)
                result[name] = dict(exists=True, kind=kind,
                                    value={'bytes': value.hex()} if isinstance(value, bytes) else value)
            except FileNotFoundError:
                result[name] = dict(exists=False)
    return result


def restore_values(original):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_SET_VALUE) as key:
        for name in VALUES:
            previous = original[name]
            if previous['exists']:
                value = previous['value']
                if isinstance(value, dict) and 'bytes' in value:
                    value = bytes.fromhex(value['bytes'])
                winreg.SetValueEx(key, name, 0, previous['kind'], value)
            else:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
        winreg.FlushKey(key)


class FullPacketLogging:
    def __init__(self):
        self.mutex = None
        self.original = None
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        self.kernel.CreateMutexW.restype = ctypes.c_void_p
        self.kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self.kernel.WaitForSingleObject.restype = ctypes.c_uint32
        self.kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
        self.kernel.CloseHandle.argtypes = [ctypes.c_void_p]

    def lock(self):
        handle = self.kernel.CreateMutexW(None, False, 'Local\\ATB1113_SC_FullPacketLogging')
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        status = self.kernel.WaitForSingleObject(handle, 0)
        if status not in (0, 0x80):
            self.kernel.CloseHandle(handle)
            raise RuntimeError('另一轮完整日志测试尚未结束，请先停止该测试。')
        self.mutex = handle

    def enable(self):
        self.lock()
        try:
            if BACKUP.exists():
                restore_values(json.loads(BACKUP.read_text(encoding='utf-8')))
                BACKUP.unlink()
            self.original = snapshot()
            BACKUP.parent.mkdir(parents=True, exist_ok=True)
            BACKUP.write_text(json.dumps(self.original, indent=2), encoding='utf-8')
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_SET_VALUE) as key:
                for name, value in VALUES.items():
                    winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, value)
                winreg.FlushKey(key)
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if self.original is not None:
                restore_values(self.original)
                self.original = None
                BACKUP.unlink(missing_ok=True)
        finally:
            if self.mutex:
                self.kernel.ReleaseMutex(self.mutex)
                self.kernel.CloseHandle(self.mutex)
                self.mutex = None


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == 'restore':
        guard = FullPacketLogging()
        guard.lock()
        try:
            if BACKUP.exists():
                restore_values(json.loads(BACKUP.read_text(encoding='utf-8')))
                BACKUP.unlink()
                print('Previous logging values restored.')
            else:
                print('No pending restore file.')
        finally:
            guard.close()
    else:
        print(json.dumps(snapshot(), indent=2))
