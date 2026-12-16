#!/usr/bin/env python3
"""Offline tests (no Mininet) for the capstone HMAC scheme: R3 vectors, unknown device,
impersonation, reboot (R5 a/b), WINDOW +/- 1 s boundary, gateway state persistence,
plus a localhost end-to-end run of the real sender/gateway copies."""
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import iotauth  # noqa: E402
import gen_keys  # noqa: E402

S = 1_000_000
T0 = 1_800_000_000 * S   # fixed fake clock (us)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keydir = os.path.join(self.tmp.name, 'keys')
        gen_keys.generate(self.keydir, ['sensor-A', 'sensor-B'], ['rogue-C'])
        self.k = {d: iotauth.load_key(os.path.join(self.keydir, f'{d}.key'))
                  for d in ('sensor-A', 'sensor-B', 'rogue-C')}
        self.store = iotauth.load_keystore(os.path.join(self.keydir, 'gateway_keys.json'))
        self.clock = Clock(T0)
        self.v = iotauth.Verifier(self.store, window_s=30, skew_s=2, clock_us=self.clock)

    def tearDown(self):
        self.tmp.cleanup()

    def msg(self, dev='sensor-A', seq=1, reading=23.0, epoch=1, ts=None, key=None):
        key = self.k[dev] if key is None else key
        return iotauth.build_message(dev, seq, reading, 0.0, epoch, T0 if ts is None else ts, key)

    def check(self, data, reason):
        ok, r, _ = self.v.verify(data)
        self.assertEqual(r, reason)
        self.assertEqual(ok, reason == 'ok')


class TestPrimitives(Base):
    def test_canonical_format(self):
        self.assertEqual(iotauth.canonical('sensor-A', 2, 7, 123, 23.5),
                         b'RSS-IOT-v1|sensor-A|2|7|123|23.500')

    def test_sign_matches_hmac(self):
        c = iotauth.canonical('sensor-A', 1, 1, T0, 23.0)
        self.assertEqual(iotauth.sign(self.k['sensor-A'], 'sensor-A', 1, 1, T0, 23.0),
                         hmac.new(self.k['sensor-A'], c, hashlib.sha256).hexdigest())

    def test_device_with_pipe_refused(self):
        with self.assertRaises(ValueError):
            iotauth.canonical('a|b', 1, 1, 1, 1.0)

    def test_keys_mode_and_enrolment(self):
        for f in os.listdir(self.keydir):
            self.assertEqual(os.stat(os.path.join(self.keydir, f)).st_mode & 0o777, 0o600, f)
        self.assertEqual(os.stat(self.keydir).st_mode & 0o777, 0o700)
        self.assertEqual(sorted(self.store), ['sensor-A', 'sensor-B'])
        self.assertEqual(len(self.k['rogue-C']), 32)


class TestR3Vectors(Base):
    def test_valid_two_sensors_all_accepted(self):
        for seq in range(1, 21):
            self.check(self.msg('sensor-A', seq), 'ok')
            self.check(self.msg('sensor-B', seq, 21.5), 'ok')

    def test_changed_reading(self):
        o = json.loads(self.msg())
        o['temp_c'] = 99.0
        self.check(json.dumps(o).encode(), 'bad_tag')

    def test_wrong_key(self):
        self.check(self.msg(key=os.urandom(32)), 'bad_tag')

    def test_missing_tag(self):
        o = json.loads(self.msg())
        del o['tag']
        self.check(json.dumps(o).encode(), 'missing_tag')

    def test_repeated_message(self):
        m = self.msg()
        self.check(m, 'ok')
        self.check(m, 'replay_or_old_seq')

    def test_older_than_window(self):
        self.check(self.msg(ts=T0 - 90 * S), 'stale_timestamp')

    def test_forged_does_not_move_state(self):
        self.check(self.msg(seq=5, key=os.urandom(32)), 'bad_tag')
        self.check(self.msg(seq=1), 'ok')


class TestOtherRejections(Base):
    def test_unknown_device(self):
        self.check(self.msg('rogue-C'), 'unknown_device')

    def test_impersonation_with_sensor_b_key(self):
        self.check(self.msg('sensor-A', key=self.k['sensor-B']), 'bad_tag')

    def test_malformed(self):
        self.check(b'{not json', 'malformed')
        self.check(b'[1,2]', 'malformed')

    def test_bad_fields(self):
        o = json.loads(self.msg())
        for field, val, reason in (('seq', 'x', 'bad_field:seq'), ('seq', True, 'bad_field:seq'),
                                   ('epoch', -1, 'bad_field:epoch'), ('ts_us', 1.5, 'bad_field:ts_us'),
                                   ('temp_c', '23', 'bad_field:temp_c'),
                                   ('temp_c', 23.0001, 'bad_field:temp_c'),
                                   ('device', 'a|b', 'bad_field:device')):
            b = dict(o, **{field: val})
            self.check(json.dumps(b).encode(), reason)

    def test_bad_tag_format(self):
        o = json.loads(self.msg())
        o['tag'] = o['tag'][:63]
        self.check(json.dumps(o).encode(), 'bad_tag_format')

    def test_future_timestamp(self):
        self.check(self.msg(ts=T0 + 3 * S), 'future_timestamp')
        self.check(self.msg(seq=2, ts=T0 + 1 * S), 'ok')


class TestWindowBoundary(Base):
    def test_window_minus_1s_accepted(self):
        self.check(self.msg(ts=T0 - 29 * S), 'ok')

    def test_window_exact_accepted(self):
        self.check(self.msg(ts=T0 - 30 * S), 'ok')

    def test_window_plus_1s_rejected(self):
        self.check(self.msg(ts=T0 - 31 * S), 'stale_timestamp')


class TestReboot(Base):
    def run_boot(self, epoch_file, naive, n=10):
        epoch = iotauth.bump_epoch(epoch_file, naive=naive)
        msgs = [self.msg('sensor-A', s, epoch=epoch) for s in range(1, n + 1)]
        return epoch, [self.v.verify(m)[1] for m in msgs], msgs

    def test_a_naive_restart_rejected(self):
        ef = os.path.join(self.tmp.name, 'a.epoch')
        e1, r1, _ = self.run_boot(ef, naive=False)
        e2, r2, _ = self.run_boot(ef, naive=True)
        self.assertEqual(e1, e2)
        self.assertEqual(r1.count('ok'), 10)
        self.assertEqual(r2.count('replay_or_old_seq'), 10)   # rejected/sent = 10/10
        print(f'\n  reboot(a) naive: rejected/sent = {r2.count("replay_or_old_seq")}/{len(r2)}', end=' ')

    def test_b_epoch_restart_accepted_and_replay_rejected(self):
        ef = os.path.join(self.tmp.name, 'b.epoch')
        e1, r1, pre = self.run_boot(ef, naive=False)
        e2, r2, _ = self.run_boot(ef, naive=False)
        self.assertEqual(e2, e1 + 1)
        with open(ef) as f:
            self.assertEqual(int(f.read()), e2)
        self.assertEqual(r1.count('ok') + r2.count('ok'), 20)
        self.check(pre[3], 'old_epoch')                       # pre-reboot datagram replayed
        print(f'\n  reboot(b) epoch {e1}->{e2}: accepted {r2.count("ok")}/{len(r2)}, '
              f'pre-reboot replay rejected', end=' ')


class TestGatewayState(Base):
    def test_restart_without_state_allows_replay(self):
        m = self.msg()
        self.check(m, 'ok')
        fresh = iotauth.Verifier(self.store, clock_us=self.clock)
        self.assertEqual(fresh.verify(m)[1], 'ok')          # documented limit

    def test_restart_with_persisted_state_blocks_replay(self):
        sp = os.path.join(self.tmp.name, 'gw_state.json')
        v1 = iotauth.Verifier(self.store, state_path=sp, clock_us=self.clock)
        m = self.msg()
        self.assertEqual(v1.verify(m)[1], 'ok')
        v2 = iotauth.Verifier(self.store, state_path=sp, clock_us=self.clock)
        self.assertEqual(v2.verify(m)[1], 'replay_or_old_seq')


class TestLocalhostEndToEnd(Base):
    """Real copies over UDP on 127.0.0.1 (no Mininet)."""

    def test_sender_gateway_roundtrip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        log = os.path.join(self.tmp.name, 'gw.jsonl')
        rej = os.path.join(self.tmp.name, 'rej.jsonl')
        sent = os.path.join(self.tmp.name, 'sent.jsonl')
        gw = subprocess.Popen([sys.executable, os.path.join(ROOT, 'src', 'iot_gateway_auth.py'),
                               '--bind', '127.0.0.1', '--port', str(port), '--log', log,
                               '--reject-log', rej, '--keys',
                               os.path.join(self.keydir, 'gateway_keys.json')],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            self.assertIn('GATEWAY READY', gw.stdout.readline())
            for dev in ('sensor-A', 'sensor-B'):
                subprocess.run([sys.executable, os.path.join(ROOT, 'src', 'iot_sender_auth.py'),
                                '--device', dev, '--target', '127.0.0.1', '--port', str(port),
                                '--count', '5', '--interval', '0.01',
                                '--key', os.path.join(self.keydir, f'{dev}.key'),
                                '--epoch-file', os.path.join(self.tmp.name, f'{dev}.epoch'),
                                '--sent-log', sent], check=True, capture_output=True, timeout=20)
            first = bytes.fromhex(json.loads(open(sent).readline())['hex'])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.sendto(first, ('127.0.0.1', port))
            time.sleep(0.5)
        finally:
            gw.terminate()
            gw.wait(timeout=10)
        acc = [json.loads(x) for x in open(log)]
        rejs = [json.loads(x) for x in open(rej)]
        self.assertEqual(len(acc), 10)
        self.assertTrue(all(r['auth'] == 'ok' for r in acc))
        self.assertEqual([r['reason'] for r in rejs], ['replay_or_old_seq'])
        self.assertEqual(rejs[0]['msg_sha256'], hashlib.sha256(first).hexdigest())


if __name__ == '__main__':
    unittest.main(verbosity=2)
