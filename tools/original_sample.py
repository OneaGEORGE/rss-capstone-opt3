#!/usr/bin/env python3
"""Phase 3: capture ONE datagram from the ORIGINAL /opt/sdwn-lab/scripts/iot_sender.py on 127.0.0.1
(its allowed local target) and print its payload length and bytes. Outside Mininet; read-only use of
the original. Run: python3 tools/original_sample.py > evidence/overhead/original_sample.txt"""
import socket, subprocess
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 56830)); s.settimeout(10)
cmd = ['python3', '/opt/sdwn-lab/scripts/iot_sender.py', '--device', 'sensor-A', '--target', '127.0.0.1',
       '--count', '1', '--temp', '21.5']
p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL)
data, _ = s.recvfrom(4096); p.wait(10)
print('# cmd: ' + ' '.join(cmd))
print(f'original_payload_bytes={len(data)}')
print('payload=' + data.decode())
