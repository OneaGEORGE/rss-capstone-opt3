#!/usr/bin/env python3
"""S2 TLS telemetry server: copy of /opt/rss-session4/scripts/service_control.py _serve() (TLS mode),
changed to keep ONE connection per sensor open and read newline-delimited JSON readings (one TLS record
each), logging per-reading timing. Cert/key are read from the course paths (never copied).
Run inside sta2: python3 src/tls_server_s2.py --timing-csv X --log Y"""
import argparse, csv, json, os, signal, socket, ssl, sys, threading, time

STATE_DIR = os.environ.get('RSS_S4_STATE', '/opt/rss-session4/state')
CERT_FILE = os.path.join(STATE_DIR, 'server.crt')
KEY_FILE = os.path.join(STATE_DIR, 'server.key')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--timing-csv', required=True)
    p.add_argument('--log', required=True)
    p.add_argument('--client-ca', help='mutual TLS: require a client cert from this CA; JSON device must equal cert CN')
    a = p.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    if a.client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=a.client_ca)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(16)
    lock = threading.Lock()
    out = open(a.timing_csv, 'w', newline='', buffering=1)
    w = csv.writer(out)
    w.writerow(['rx_us', 'ts_us', 'device', 'seq', 'len', 'parse_ns'])
    logf = open(a.log, 'a', buffering=1)

    def log(**kw):
        with lock:
            logf.write(json.dumps(dict(ts=round(time.time(), 6), **kw), sort_keys=True) + '\n')

    def handle(conn, addr):
        t0 = time.perf_counter_ns()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            cn = None
            if a.client_ca:
                cn = dict(x[0] for x in tls.getpeercert()['subject']).get('commonName')
            log(event='handshake_ok', src_ip=addr[0], version=tls.version(), cipher=tls.cipher()[0],
                server_handshake_ns=time.perf_counter_ns() - t0, client_cn=cn)
            f = tls.makefile('rb')
            n = 0
            for line in f:
                rx_us = time.time_ns() // 1000
                t1 = time.perf_counter_ns()
                m = json.loads(line)
                pn = time.perf_counter_ns() - t1
                if a.client_ca and m.get('device') != cn:      # device name bound to the client cert
                    log(event='reject', reason='device_cert_mismatch', src_ip=addr[0], client_cn=cn,
                        device_claimed=m.get('device'), seq=m.get('seq'))
                    continue
                with lock:
                    w.writerow([rx_us, m['ts_us'], m['device'], m['seq'], len(line), pn])
                n += 1
            log(event='closed', src_ip=addr[0], readings=n)
            tls.close()
        except (ssl.SSLError, OSError, ValueError, KeyError) as exc:
            log(event='error', src_ip=addr[0], error=f'{type(exc).__name__}: {exc}')

    def stop(*_):
        out.flush(); logf.flush()
        os._exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(f'TLS SERVER READY on {a.bind}:{a.port}', flush=True)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == '__main__':
    main()
