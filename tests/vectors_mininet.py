#!/usr/bin/env python3
"""R3 attack/test vectors, sent over the emulated WLAN to the auth gateway (10.0.0.2:56830).
Each datagram is recorded in a manifest (vector, expected, msg_sha256) so tools/check_vectors.py
can match it to the gateway rejection log. Replays are taken from the sensor's sent-log, which
stands in for sniffing the open radio."""
import argparse
import hashlib
import json
import os
import secrets
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
import iotauth  # noqa: E402

EXPECTED = {'changed_reading': 'bad_tag', 'wrong_key': 'bad_tag', 'missing_tag': 'missing_tag',
            'replay': 'replay_or_old_seq', 'stale': 'stale_timestamp',
            'unknown_device': 'unknown_device', 'spoof_A_with_B_key': 'bad_tag',
            'reboot_replay_pre_reboot': 'old_epoch'}


def sent(path, offset):
    """offset=1: last datagram of the sent-log, 2: the one before, ..."""
    with open(path, encoding='utf-8') as f:
        rows = [json.loads(x) for x in f if x.strip()]
    return bytes.fromhex(rows[-offset]['hex'])


def now_us():
    return time.time_ns() // 1000


def make(name, a):
    keys = os.path.join(ROOT, 'keys')
    k = lambda d: iotauth.load_key(os.path.join(keys, f'{d}.key'))  # noqa: E731
    if name == 'replay':
        return sent(a.sent_log, 1)
    if name == 'reboot_replay_pre_reboot':
        return sent(a.sent_log, 2)
    last = json.loads(sent(a.sent_log, 1))
    ep, sq = last['epoch'], last['seq']
    if name == 'changed_reading':
        last['temp_c'] = round(last['temp_c'] + 10.0, 3)
        return json.dumps(last).encode()
    if name == 'missing_tag':
        last.pop('tag')
        return json.dumps(last).encode()
    if name == 'wrong_key':
        return iotauth.build_message('sensor-A', sq + 1000, 23.0, round(time.time(), 3), ep, now_us(),
                                     secrets.token_bytes(32))
    if name == 'spoof_A_with_B_key':
        return iotauth.build_message('sensor-A', sq + 2000, 23.0, round(time.time(), 3), ep, now_us(),
                                     k('sensor-B'))
    if name == 'unknown_device':
        return iotauth.build_message('rogue-C', 1, 23.0, round(time.time(), 3), 1, now_us(), k('rogue-C'))
    if name == 'stale':
        ts = now_us() - int((a.window + 60) * 1_000_000)
        return iotauth.build_message('sensor-A', sq + 500, 23.0, round(ts / 1e6, 3), ep, ts, k('sensor-A'))
    raise ValueError(name)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--vectors', required=True, help='comma list of ' + ','.join(EXPECTED))
    p.add_argument('--sent-log', required=True, help="sensor-A's sent-log (JSONL, hex)")
    p.add_argument('--manifest', required=True)
    p.add_argument('--station', required=True, help='name of the sending station (recorded only)')
    p.add_argument('--window', type=float, default=iotauth.DEFAULT_WINDOW_S)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    a = p.parse_args()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, \
            open(a.manifest, 'a', encoding='utf-8') as m:
        for name in a.vectors.split(','):
            data = make(name, a)
            s.sendto(data, (a.target, a.port))
            m.write(json.dumps({'vector': name, 'expected': EXPECTED[name], 'station': a.station,
                                'len': len(data), 'msg_sha256': hashlib.sha256(data).hexdigest()}) + '\n')
            print(f'VECTOR {name} sent from {a.station} ({len(data)} B)', flush=True)
            time.sleep(0.2)


if __name__ == '__main__':
    main()
