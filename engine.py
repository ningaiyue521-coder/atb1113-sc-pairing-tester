"""Real SMP stack in a virtual link, plus optional hardware HCI transport."""
from __future__ import annotations

import asyncio
import time

from capture import classify, now_text, smp_summary


SCENARIOS = {
    'sc_ok': '正常 SC 配对',
    'sc_silent': 'SC Response 后响应方不回公钥（人工故障注入）',
    'legacy': '响应方关闭 SC，协商 Legacy',
}


def config(sc=True, initiator=True):
    from bumble.pairing import PairingConfig, PairingDelegate
    # Same IO/Auth/key size and requested key masks as the supplied Linux capture.
    delegate = PairingDelegate(
        io_capability=PairingDelegate.NO_OUTPUT_NO_INPUT,
        local_initiator_key_distribution=5 if initiator else (0 if sc else 1),
        local_responder_key_distribution=7 if initiator else (0 if sc else 1),
        maximum_encryption_key_size=16,
    )
    return PairingConfig(sc=sc, mitm=False, bonding=True, delegate=delegate)


class Trace:
    def __init__(self, emit):
        self.events = []
        self.emit = emit
        self.start = time.monotonic()

    def record(self, direction, pdu):
        event = smp_summary(bytes(pdu), direction, time.monotonic() - self.start)
        self.events.append(event)
        detail = f" auth=0x{event['auth']:02X}" if 'auth' in event else ''
        self.emit(f"{event['time']:7.3f}s {direction} {event['name']}{detail}")

    def wrap(self, device):
        original_send = device.smp_manager.send_command
        original_receive = device.smp_manager.on_smp_pdu

        def send(connection, command):
            self.record('TX', bytes(command))
            return original_send(connection, command)

        def receive(connection, pdu):
            self.record('RX', pdu)
            return original_receive(connection, pdu)

        device.smp_manager.send_command = send
        device.smp_manager.on_smp_pdu = receive

    def report(self, source, evidence, encrypted, **extra):
        code, conclusion = classify(self.events, encrypted)
        return dict(source=source, evidence=evidence, generated=now_text(),
                    sessions=[dict(peer=extra.pop('peer', 'virtual peripheral'), handle=0,
                                   events=self.events, encrypted=encrypted,
                                   code=code, conclusion=conclusion)], **extra)


async def simulate(scenario='sc_ok', timeout=2.0, emit=print):
    """Use two Bumble host/controller stacks. Never claim to emulate ATB silicon."""
    if scenario not in SCENARIOS:
        raise ValueError('未知模拟场景')
    from bumble.testing.test_utils import TwoDevices
    from bumble import smp

    trace = Trace(emit)
    pair = TwoDevices()
    central, peripheral = pair.devices
    central.pairing_config_factory = lambda _: config(True, True)
    peripheral.pairing_config_factory = lambda _: config(scenario != 'legacy', False)
    if scenario == 'sc_silent':
        class SilentPublicKeySession(smp.Session):
            def on_smp_pairing_public_key_command(self, command):
                emit('故障注入：虚拟响应方收到公钥后故意不继续处理。')
        peripheral.smp_manager.session_proxy = SilentPublicKeySession
    trace.wrap(central)
    emit('SIMULATION：两端均为软件协议栈，目标不是实际 1113。')
    emit(SCENARIOS[scenario])
    await pair.setup_connection()
    connection = pair.connections[0]
    outcome = 'UNKNOWN'
    try:
        await asyncio.wait_for(connection.pair(), timeout)
        outcome = 'PAIRING_COMPLETE'
    except asyncio.TimeoutError:
        outcome = 'HARNESS_TIMEOUT'
        emit(f'测试工具等待 {timeout:g} 秒后停止；这不是芯片实测超时，也不冒充协议 30 秒超时。')
    except Exception as error:
        outcome = f'{type(error).__name__}: {error}'
        emit(outcome)
    finally:
        encrypted = bool(connection.encryption)
        await connection.disconnect()
    return trace.report(SCENARIOS[scenario], 'SIMULATION', encrypted,
                        scenario=scenario, outcome=outcome,
                        timeout_seconds=timeout,
                        note='人工构造的协议场景，未模拟 ATB1113 固件、芯片时序或安卓厂商蓝牙栈。')


async def probe(transport_name, address, *, sc=True, address_type='public', timeout=35, emit=print):
    """A dedicated HCI adapter is required. No OS driver is changed here."""
    from bumble.device import Device, DeviceConfiguration
    from bumble.hci import Address
    from bumble.transport import open_transport

    async with await open_transport(transport_name) as (source, sink):
        device_config = DeviceConfiguration()
        device_config.name = 'SC-Test-Central'
        device = Device.from_config_with_hci(device_config, source, sink)
        device.pairing_config_factory = lambda _: config(sc, True)
        trace = Trace(emit)
        trace.wrap(device)
        await device.power_on()
        peer = Address(address, Address.PUBLIC_DEVICE_ADDRESS if address_type == 'public' else Address.RANDOM_DEVICE_ADDRESS)
        connection = await device.connect(peer, timeout=timeout)
        outcome = 'UNKNOWN'
        try:
            await asyncio.wait_for(connection.pair(), timeout)
            outcome = 'PAIRING_COMPLETE'
        except asyncio.TimeoutError:
            outcome = 'HARNESS_TIMEOUT'
        except Exception as error:
            outcome = f'{type(error).__name__}: {error}'
        finally:
            encrypted = bool(connection.encryption)
            try:
                await connection.disconnect()
            except Exception:
                pass
        return trace.report(transport_name, 'HCI_REAL_DEVICE', encrypted,
                            peer=address, outcome=outcome, requested_sc=sc,
                            note='Bumble 主机与真实目标配对；不是 Linux/安卓栈本身，也不证明覆盖其全部兼容性。')
