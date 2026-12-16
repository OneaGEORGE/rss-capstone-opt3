#!/usr/bin/env python3
"""Generate lab-only per-device keys: keys/<device>.key (32 random bytes, 0600) and the
gateway keystore keys/gateway_keys.json (enrolled devices only, device -> hex key, 0600)."""
import argparse
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src'))
import iotauth  # noqa: E402


def write_0600(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.chmod(path, 0o600)


def generate(keydir, enrolled, extra=(), force=False):
    os.makedirs(keydir, mode=0o700, exist_ok=True)
    os.chmod(keydir, 0o700)
    store = {}
    for dev in list(enrolled) + list(extra):
        if not iotauth.DEVICE_RE.match(dev):
            raise ValueError(f'bad device name {dev!r}')
        path = os.path.join(keydir, f'{dev}.key')
        if force or not os.path.exists(path):
            write_0600(path, secrets.token_bytes(32))
        if dev in enrolled:
            store[dev] = iotauth.load_key(path).hex()
    write_0600(os.path.join(keydir, 'gateway_keys.json'),
               json.dumps(store, indent=1, sort_keys=True).encode())
    return store


def main():
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--keydir', default=os.path.join(base, 'keys'))
    p.add_argument('--enroll', nargs='+', default=['sensor-A', 'sensor-B'])
    p.add_argument('--not-enrolled', nargs='*', default=['rogue-C'])
    p.add_argument('--force', action='store_true', help='overwrite existing keys')
    a = p.parse_args()
    store = generate(a.keydir, a.enroll, a.not_enrolled, a.force)
    print(f'keys in {os.path.abspath(a.keydir)}: enrolled={sorted(store)} not_enrolled={a.not_enrolled}')


if __name__ == '__main__':
    main()
