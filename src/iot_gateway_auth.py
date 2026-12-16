#!/usr/bin/env python3
"""Isolated Wi-Fi IoT exercise: bounded UDP telemetry gateway, not a CoAP/MQTT broker."""
# Capstone copy: verifies HMAC-SHA256 tags, freshness and replay (see iotauth.py). --auth off = baseline.
import argparse
import hashlib
import json
import os
import signal
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import iotauth  # noqa: E402

RUNNING = True

def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False

def main():
    p = argparse.ArgumentParser(description='Classroom UDP telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--log', default='/opt/sdwn-lab/state/iot-gateway.jsonl')
    p.add_argument('--auth', choices=['on', 'off'], default='on')
    p.add_argument('--keys', default=str(Path(__file__).resolve().parent.parent/'keys'/'gateway_keys.json'))
    p.add_argument('--reject-log', help='rejection JSONL (default: <log>.rejects.jsonl)')
    p.add_argument('--window', type=float, default=iotauth.DEFAULT_WINDOW_S, help='max age in s')
    p.add_argument('--skew', type=float, default=iotauth.DEFAULT_SKEW_S, help='max future skew in s')
    p.add_argument('--state', help='persist per-device (epoch, seq) to this JSON file')
    p.add_argument('--timing-csv', help='per-message timing CSV (R4)')
    a = p.parse_args()
    verifier = None
    if a.auth == 'on':
        verifier = iotauth.Verifier(iotauth.load_keystore(a.keys), a.window, a.skew, a.state)
    rej = open(a.reject_log or a.log+'.rejects.jsonl', 'a', encoding='utf-8', buffering=1)
    tcsv = open(a.timing_csv, 'a', encoding='utf-8', buffering=1) if a.timing_csv else None
    if tcsv and tcsv.tell() == 0:
        tcsv.write('auth,rx_us,ts_us,device,epoch,seq,len,verify_ns,total_ns,result\n')
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(a.log, 'a', encoding='utf-8', buffering=1) as log:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.settimeout(1.0)
        print(f'GATEWAY READY on {a.bind}:{a.port}', flush=True)
        while RUNNING:
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            rx_us = time.time_ns()//1000
            t0 = time.perf_counter_ns()
            vns = ''
            payload = None
            if verifier is not None:
                v0 = time.perf_counter_ns()
                ok, reason, pl = verifier.verify(data)
                vns = time.perf_counter_ns() - v0
                if not ok:
                    pl = pl if isinstance(pl, dict) else {}
                    rej.write(json.dumps({'event_type':'iot_auth_reject',
                        't_utc':datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                        'src_ip':source[0], 'src_port':source[1],
                        'device_claimed':str(pl.get('device'))[:40] if 'device' in pl else None,
                        'epoch':pl.get('epoch'), 'seq':pl.get('seq'), 'reason':reason,
                        'msg_sha256':hashlib.sha256(data).hexdigest()}, sort_keys=True)+'\n')
                    if tcsv:
                        tcsv.write(f'on,{rx_us},,,,,{len(data)},{vns},{time.perf_counter_ns()-t0},{reason}\n')
                    continue
            try:
                payload = json.loads(data.decode('utf-8'))
                device = str(payload['device'])[:40]
                temp = float(payload['temp_c'])
                seq = int(payload['seq'])
                if not (-50 <= temp <= 150):
                    raise ValueError('temperature outside accepted input range')
                record = {'ts':round(time.time(), 3), 'src_ip':source[0],
                          'device':device, 'seq':seq, 'temp_c':temp,
                          'application_anomaly': bool(temp >= 70)}
                if verifier is not None:
                    record['auth'] = 'ok'
                    record['epoch'] = payload['epoch']
            except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
                record = {'ts':round(time.time(), 3), 'src_ip':source[0],
                          'error':f'invalid telemetry: {type(exc).__name__}'}
            count += 1
            log.write(json.dumps(record, sort_keys=True)+'\n')
            if tcsv:
                tcsv.write(f"{a.auth},{rx_us},{payload.get('ts_us','') if isinstance(payload, dict) else ''},"
                           f"{record.get('device','')},{record.get('epoch','')},{record.get('seq','')},"
                           f"{len(data)},{vns},{time.perf_counter_ns()-t0},{'ok' if 'error' not in record else 'invalid'}\n")
            if count <= 6 or count % 20 == 0:
                print(json.dumps(record, sort_keys=True), flush=True)
    rej.close()
    if tcsv:
        tcsv.close()
    print('GATEWAY STOPPED', flush=True)

if __name__ == '__main__':
    main()
