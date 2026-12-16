#!/usr/bin/env python3
"""S2 TLS telemetry client: copy of /opt/rss-session4/scripts/net_message_client.py send_tls()
(certificate verification ON: cafile=server.crt, check_hostname True, server_hostname 10.0.0.2),
changed to send N readings over ONE connection, one sendall (= one TLS record) per reading.
Readings are the same JSON as iot_sender_auth.py --auth off (TLS replaces the HMAC tag)."""
import argparse, json, os, socket, ssl, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import iotauth  # noqa: E402

SERVER_IP = '10.0.0.2'
CERT_FILE = os.path.join(os.environ.get('RSS_S4_STATE', '/opt/rss-session4/state'), 'server.crt')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--device', required=True)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--summary', required=True, help='JSON line appended with handshake time etc.')
    p.add_argument('--cert', help='mutual TLS: client certificate (PEM)')
    p.add_argument('--key', help='mutual TLS: client private key (PEM)')
    p.add_argument('--probe', action='store_true', help='after sending, wait 1 s for a server alert (mTLS tests)')
    a = p.parse_args()
    if not 1 <= a.count <= 1000 or not 0.01 <= a.interval <= 5:
        p.error('count 1..1000, interval 0.01..5')
    context = ssl.create_default_context(cafile=CERT_FILE)   # verification stays ON
    if a.cert:
        context.load_cert_chain(certfile=a.cert, keyfile=a.key)
    t0 = time.perf_counter_ns()
    raw = socket.create_connection((SERVER_IP, a.port), timeout=8.0)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # no Nagle merging of readings
    t_tcp = time.perf_counter_ns()
    tls = context.wrap_socket(raw, server_hostname=SERVER_IP)
    t_tls = time.perf_counter_ns()
    lens, err = [], None
    try:
        for seq in range(1, a.count + 1):
            data = iotauth.build_message(a.device, seq, a.temp, round(time.time(), 3), 1,
                                         time.time_ns() // 1000, None) + b'\n'
            tls.sendall(data)
            lens.append(len(data))
            time.sleep(a.interval)
        if a.probe:
            tls.settimeout(1.0)
            tls.recv(1)              # surfaces a server-side alert (e.g. certificate required) if any
    except socket.timeout:
        pass
    except (ssl.SSLError, OSError) as exc:
        err = f'{type(exc).__name__}: {exc}'
    ver, cip = tls.version(), tls.cipher()[0]
    tls.close()
    s = dict(device=a.device, verified=True, version=ver, cipher=cip,
             tcp_connect_us=(t_tcp - t0) / 1e3, tls_handshake_us=(t_tls - t_tcp) / 1e3,
             total_setup_us=(t_tls - t0) / 1e3, count=a.count, plaintext_len_min=min(lens, default=0),
             plaintext_len_max=max(lens, default=0), client_cert=bool(a.cert), error=err)
    with open(a.summary, 'a') as f:
        f.write(json.dumps(s) + '\n')
    print(f'SENT {a.count} readings over TLS from {a.device} (setup {s["total_setup_us"]:.0f} us)', flush=True)


if __name__ == '__main__':
    main()
