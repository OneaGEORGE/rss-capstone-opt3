#!/usr/bin/env python3
"""HMAC-SHA256 message authentication for the RSS Session 3 IoT telemetry (capstone Option 3).

canonical(), sign(), build_message(), bump_epoch() for the sender; Verifier for the gateway.
Lab-only keys. Standard library only."""
import hashlib
import hmac
import json
import math
import os
import re
import time

VERSION = 'RSS-IOT-v1'
DEVICE_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')
TAG_RE = re.compile(r'^[0-9a-f]{64}$')
READING_FIELD = 'temp_c'          # the original reading field keeps its meaning
DEFAULT_WINDOW_S = 30.0
DEFAULT_SKEW_S = 2.0


def canonical(device, epoch, seq, ts_us, reading):
    """Canonical bytes: RSS-IOT-v1|device|epoch|seq|ts_us|reading:.3f (UTF-8)."""
    if not isinstance(device, str) or not DEVICE_RE.match(device):
        raise ValueError('device must match ^[A-Za-z0-9_-]{1,32}$')
    return f'{VERSION}|{device}|{int(epoch)}|{int(seq)}|{int(ts_us)}|{float(reading):.3f}'.encode('utf-8')


def sign(key, device, epoch, seq, ts_us, reading):
    """hex(HMAC-SHA256(key, canonical))."""
    return hmac.new(key, canonical(device, epoch, seq, ts_us, reading), hashlib.sha256).hexdigest()


def load_key(path):
    with open(path, 'rb') as f:
        key = f.read()
    if len(key) != 32:
        raise ValueError(f'{path}: expected 32 key bytes, got {len(key)}')
    return key


def load_keystore(path):
    """Gateway keystore: JSON {device: hex key}."""
    with open(path, encoding='utf-8') as f:
        raw = json.load(f)
    return {d: bytes.fromhex(k) for d, k in raw.items()}


def build_message(device, seq, reading, sent_at, epoch, ts_us, key=None):
    """Original fields plus epoch/ts_us; plus tag when key is given (auth on)."""
    reading = round(float(reading), 3)
    obj = {'device': device, 'seq': seq, READING_FIELD: reading, 'sent_at': sent_at,
           'epoch': epoch, 'ts_us': ts_us}
    if key is not None:
        obj['tag'] = sign(key, device, epoch, seq, ts_us, reading)
    return json.dumps(obj).encode('utf-8')


def _write_fsync(path, text):
    tmp = f'{path}.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def bump_epoch(path, naive=False):
    """Boot: read the stored epoch, increment it, persist with fsync, return it.
    naive=True models a sensor without the fix: the epoch is NOT incremented."""
    try:
        with open(path, encoding='utf-8') as f:
            epoch = int(f.read().strip() or 0)
    except FileNotFoundError:
        epoch = 0
    if naive:
        return epoch
    epoch += 1
    _write_fsync(path, f'{epoch}\n')
    return epoch


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


class Verifier:
    """Gateway checks, in this order, stopping at the first failure:
    malformed, missing_tag, bad_field:<name>, unknown_device, bad_tag_format, bad_tag,
    stale_timestamp / future_timestamp, old_epoch / replay_or_old_seq.
    Per-device state (last accepted (epoch, seq)) changes only after full acceptance."""

    def __init__(self, keys, window_s=DEFAULT_WINDOW_S, skew_s=DEFAULT_SKEW_S,
                 state_path=None, clock_us=None):
        self.keys = dict(keys)
        self.window_us = int(window_s * 1_000_000)
        self.skew_us = int(skew_s * 1_000_000)
        self.state_path = state_path
        self.clock_us = clock_us or (lambda: time.time_ns() // 1000)
        self.last = {}                       # device -> (epoch, seq)
        if state_path and os.path.exists(state_path):
            with open(state_path, encoding='utf-8') as f:
                self.last = {d: tuple(v) for d, v in json.load(f).items()}

    def verify(self, data):
        """Return (ok, reason, payload). reason is 'ok' when accepted; payload may be None."""
        try:
            p = json.loads(data.decode('utf-8'))
        except (UnicodeError, ValueError):
            return False, 'malformed', None
        if not isinstance(p, dict):
            return False, 'malformed', None
        if 'tag' not in p:
            return False, 'missing_tag', p
        dev = p.get('device')
        if not isinstance(dev, str) or not DEVICE_RE.match(dev):
            return False, 'bad_field:device', p
        for name, lo in (('epoch', 0), ('seq', 1), ('ts_us', 1)):
            if not _is_int(p.get(name)) or p[name] < lo:
                return False, f'bad_field:{name}', p
        r = p.get(READING_FIELD)
        if (not isinstance(r, (int, float)) or isinstance(r, bool) or not math.isfinite(r)
                or not -50 <= r <= 150 or round(float(r), 3) != r):
            return False, f'bad_field:{READING_FIELD}', p
        key = self.keys.get(dev)
        if key is None:
            return False, 'unknown_device', p
        tag = p['tag']
        if not isinstance(tag, str) or not TAG_RE.match(tag):
            return False, 'bad_tag_format', p
        expected = sign(key, dev, p['epoch'], p['seq'], p['ts_us'], r)
        if not hmac.compare_digest(expected, tag):
            return False, 'bad_tag', p
        now = self.clock_us()
        if now - p['ts_us'] > self.window_us:
            return False, 'stale_timestamp', p
        if p['ts_us'] - now > self.skew_us:
            return False, 'future_timestamp', p
        last = self.last.get(dev)
        if last is not None:
            if p['epoch'] < last[0]:
                return False, 'old_epoch', p
            if (p['epoch'], p['seq']) <= last:
                return False, 'replay_or_old_seq', p
        self.last[dev] = (p['epoch'], p['seq'])
        if self.state_path:
            _write_fsync(self.state_path, json.dumps(self.last, sort_keys=True))
        return True, 'ok', p
