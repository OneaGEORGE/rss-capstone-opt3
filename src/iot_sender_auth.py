#!/usr/bin/env python3
"""Sends bounded classroom UDP sensor readings inside the 10.0.0.0/24 lab."""
# Capstone copy: adds epoch/ts_us and an HMAC-SHA256 tag (see iotauth.py). --auth off = baseline.
import argparse
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import iotauth  # noqa: E402

def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor traffic')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--auth', choices=['on', 'off'], default='on')
    p.add_argument('--key', help='device key file (default keys/<device>.key)')
    p.add_argument('--epoch-file', help='boot epoch state file (default state/<device>.epoch)')
    p.add_argument('--naive-reboot', action='store_true',
                   help='R5 case (a): do NOT increment the epoch on start')
    p.add_argument('--sent-log', help='JSONL of every datagram sent (hex), for replay tests')
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 1000 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..1000 and interval 0.01..5 seconds')
    if not (0 < a.port < 65536):
        p.error('invalid UDP port')
    if not iotauth.DEVICE_RE.match(a.device):
        p.error('device must match ^[A-Za-z0-9_-]{1,32}$')
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    key = None
    if a.auth == 'on':
        key = iotauth.load_key(a.key or os.path.join(base, 'keys', f'{a.device}.key'))
    epoch_file = a.epoch_file or os.path.join(base, 'state', f'{a.device}.epoch')
    os.makedirs(os.path.dirname(os.path.abspath(epoch_file)), exist_ok=True)
    epoch = iotauth.bump_epoch(epoch_file, naive=a.naive_reboot)
    sent_log = open(a.sent_log, 'a', encoding='utf-8', buffering=1) if a.sent_log else None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(1, a.count+1):
            data = iotauth.build_message(a.device, seq, a.temp, round(time.time(),3), epoch,
                                         time.time_ns()//1000, key)
            sock.sendto(data, (a.target,a.port))
            if sent_log:
                sent_log.write(json.dumps({'device': a.device, 'epoch': epoch, 'seq': seq,
                                           'len': len(data), 'hex': data.hex()})+'\n')
            time.sleep(a.interval)
    if sent_log:
        sent_log.close()
    print(f'SENT {a.count} UDP telemetry packets from {a.device} to {a.target}:{a.port} '
          f'(auth={a.auth}, epoch={epoch})', flush=True)

if __name__ == '__main__':
    main()
