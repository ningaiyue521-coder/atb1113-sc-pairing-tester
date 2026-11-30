from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from capture import read_capture, report_text


def main():
    parser = argparse.ArgumentParser(description='1113 SC 配对复测：模拟、Windows、专用 HCI、抓包分析')
    parser.add_argument('--out', default='result.json')
    commands = parser.add_subparsers(dest='action', required=True)
    sim = commands.add_parser('simulate')
    sim.add_argument('scenario', choices=['sc_ok', 'sc_silent', 'legacy'])
    sim.add_argument('--timeout', type=float, default=2)
    analyze = commands.add_parser('analyze')
    analyze.add_argument('file')
    commands.add_parser('scan')
    pair = commands.add_parser('pair')
    pair.add_argument('address')
    pair.add_argument('--fresh', action='store_true', help='解除指定目标在 Windows 中的配对后重配')
    watch = commands.add_parser('watch')
    watch.add_argument('--name', default='BLE RMC')
    watch.add_argument('--address', default='')
    watch.add_argument('--seconds', type=float, default=120)
    watch.add_argument('--fresh', action='store_true')
    hci = commands.add_parser('hci')
    hci.add_argument('transport', help='例如 usb:0 或 Linux hci-socket:0；需要可用的专用 HCI 接口')
    hci.add_argument('address')
    hci.add_argument('--legacy', action='store_true')
    hci.add_argument('--address-type', choices=['public', 'random'], default='public')
    args = parser.parse_args()
    if args.action == 'analyze':
        report = read_capture(args.file)
    elif args.action == 'simulate':
        from engine import simulate
        report = asyncio.run(simulate(args.scenario, args.timeout))
    elif args.action == 'hci':
        from engine import probe
        report = asyncio.run(probe(args.transport, args.address, sc=not args.legacy,
                                  address_type=args.address_type))
    else:
        from radio import scan, pair_windows, wait_and_pair
        if args.action == 'scan':
            report = dict(evidence='BLE_SCAN', devices=asyncio.run(scan()))
        elif args.action == 'watch':
            report = asyncio.run(wait_and_pair(args.name, args.address,
                                               seconds=args.seconds, fresh=args.fresh))
        else:
            report = asyncio.run(pair_windows(args.address, fresh=args.fresh))
    Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    if 'sessions' in report:
        print(report_text(report))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    print('已保存：', Path(args.out).resolve())


if __name__ == '__main__':
    import sys
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    main()
