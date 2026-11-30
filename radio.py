"""Windows system-stack test. This API does NOT expose or force SMP SC."""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

from capture import now_text


async def scan(seconds=8):
    from bleak import BleakScanner
    found = await BleakScanner.discover(timeout=seconds, return_adv=True)
    rows = []
    for device, adv in found.values():
        rows.append(dict(address=device.address, name=adv.local_name or device.name or '(无设备名)',
                         rssi=adv.rssi, services=adv.service_uuids,
                         manufacturer_ids=list(adv.manufacturer_data),
                         likely_remote=any('1812' in u.lower() for u in adv.service_uuids)
                         or any(s in (adv.local_name or device.name or '').upper() for s in ('RMC', '1113'))))
    return sorted(rows, key=lambda r: (not r['likely_remote'], -r['rssi']))


async def wait_and_pair(name='BLE RMC', address='', *, seconds=120, fresh=False, emit=print):
    """Stop scanning and pair immediately on the desired advertisement."""
    from bleak import BleakScanner
    loop = asyncio.get_running_loop()
    target = loop.create_future()

    def detected(device, adv):
        matched = (device.address.upper() == address.upper()) if address else (
            (adv.local_name or device.name or '').replace(' ', '').lower() == name.replace(' ', '').lower())
        if matched and not target.done():
            target.set_result(device.address)

    emit(f'持续等待 {name or address}，最长 {seconds:g} 秒；发现后立即配对。')
    try:
        async with BleakScanner(detection_callback=detected):
            actual_address = await asyncio.wait_for(target, seconds)
    except asyncio.TimeoutError:
        emit('等待结束，期间未观察到目标广播。没有执行配对。')
        return dict(evidence='WINDOWS_SYSTEM_STACK', generated=now_text(),
                    address=address, target_name=name, result='TARGET_NOT_SEEN',
                    success=False, sc_mode='UNKNOWN', encrypted_link_observed=False,
                    note='等待目标广播超时，不是一次配对失败。')
    emit(f'已发现目标 {actual_address}，立即开始。')
    return await pair_windows(actual_address, fresh=fresh, emit=emit)


async def pair_windows(address, *, fresh=False, timeout=40, emit=print):
    if sys.platform != 'win32':
        raise RuntimeError('系统配对模式当前仅支持 Windows。Linux 请使用 HCI 模式。')
    from winrt.windows.devices.bluetooth import BluetoothLEDevice
    from winrt.windows.devices.enumeration import (
        DeviceInformation, DevicePairingKinds, DevicePairingProtectionLevel,
        DevicePairingResultStatus, DeviceUnpairingResultStatus,
    )
    report = dict(evidence='WINDOWS_SYSTEM_STACK', address=address, generated=now_text(),
                  requested_fresh=fresh, sc_mode='UNKNOWN', encrypted_link_observed=False,
                  timeline=[],
                  note='系统 API 返回配对状态；若底层 ETW 采集成功，再单独分析实际 SMP 报文。')
    device = None
    trace = None
    connection_token = None
    start = time.monotonic()

    def record(stage, **fields):
        entry = dict(time=now_text(), elapsed=round(time.monotonic()-start, 3), stage=stage, **fields)
        report['timeline'].append(entry)
        emit(f"{entry['elapsed']:.3f}s {stage}" + (' ' + str(fields) if fields else ''))

    try:
        try:
            from wintrace import HciTrace
            trace = HciTrace(emit)
            if not trace.start():
                trace = None
        except Exception as error:
            report['trace_start_error'] = str(error)
        device = await asyncio.wait_for(BluetoothLEDevice.from_bluetooth_address_async(
            int(address.replace(':', '').replace('-', ''), 16)), timeout)
        if device is None:
            raise RuntimeError('Windows 无法创建此 BLE 设备，请先扫描并确认设备仍在广播。')
        info = await DeviceInformation.create_from_id_async(device.device_information.id)
        report['already_paired_before'] = bool(info.pairing.is_paired)
        report['can_pair_before'] = bool(info.pairing.can_pair)
        record('DEVICE_READY', connection_status=device.connection_status.name,
               can_pair=report['can_pair_before'], already_paired=report['already_paired_before'])

        def connection_changed(sender, _args):
            record('CONNECTION_STATUS_CHANGED', status=sender.connection_status.name)

        connection_token = device.add_connection_status_changed(connection_changed)
        if fresh and info.pairing.is_paired:
            emit('仅解除所选目标在 Windows 的旧配对；目标板也需进入允许重新配对的状态。')
            result = await asyncio.wait_for(info.pairing.unpair_async(), timeout)
            report['unpair_status'] = result.status.name
            if result.status not in (DeviceUnpairingResultStatus.UNPAIRED,
                                     DeviceUnpairingResultStatus.ALREADY_UNPAIRED):
                raise RuntimeError(f'解除旧配对失败：{result.status.name}')
            info = await DeviceInformation.create_from_id_async(device.device_information.id)
        if info.pairing.is_paired:
            report.update(result='ALREADY_PAIRED_NOT_FRESH', success=False)
            emit('目标已有配对，未重新执行握手；此结果不算一次新的配对测试。')
            return report
        custom = info.pairing.custom

        def confirm(_sender, args):
            # Only a Just Works confirmation ceremony is requested. No PIN/passkey guessing.
            record('WINDOWS_PAIRING_CEREMONY', kind=args.pairing_kind.name)
            args.accept()

        token = custom.add_pairing_requested(confirm)
        try:
            emit('Windows 正在发起配对，请保持目标板可连接、可配对。')
            pair_start = time.monotonic()
            record('PAIR_ASYNC_START')
            result = await asyncio.wait_for(custom.pair_async(
                DevicePairingKinds.CONFIRM_ONLY, DevicePairingProtectionLevel.ENCRYPTION), timeout)
            report['pair_api_duration_seconds'] = round(time.monotonic()-pair_start, 3)
            record('PAIR_ASYNC_RESULT', status=result.status.name,
                   protection=result.protection_level_used.name)
        finally:
            custom.remove_pairing_requested(token)
        report.update(result=result.status.name,
                      protection_level_used=result.protection_level_used.name,
                      success=result.status == DevicePairingResultStatus.PAIRED)
        emit(f"Windows 配对结果：{report['result']}，保护级别：{report['protection_level_used']}，SC 模式仍未知。")
    except Exception as error:
        report.update(result='ERROR', success=False, error=f'{type(error).__name__}: {error}')
        emit(report['error'])
    finally:
        report['duration_seconds'] = round(time.monotonic() - start, 3)
        if device is not None:
            if connection_token is not None:
                device.remove_connection_status_changed(connection_token)
            device.close()
        if trace is not None:
            try:
                report['hci_trace'] = trace.finish()
                path = report['hci_trace'].get('analysis')
                if path:
                    analysis = json.loads(Path(path).read_text(encoding='utf-8'))
                    target = [s for s in analysis['sessions'] if s.get('peer', '').upper() == address.upper()]
                    report['hci_sessions'] = target
                    for item in target:
                        request = next((e for e in item['events'] if e['opcode'] == 1), None)
                        response = next((e for e in item['events'] if e['opcode'] == 2), None)
                        if request and response:
                            report['sc_mode'] = 'SC' if request.get('sc') and response.get('sc') else 'LEGACY'
                        if item.get('encrypted'):
                            report['encrypted_link_observed'] = True
                        emit('实际 HCI：' + item['conclusion'])
            except Exception as error:
                report['trace_finish_error'] = f'{type(error).__name__}: {error}'
                emit('HCI 跟踪解析失败，保留 ETL：' + str(error))
    return report
