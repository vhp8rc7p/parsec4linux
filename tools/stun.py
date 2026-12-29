"""Minimal ICE/STUN (RFC 5389 / 8445) short-term-credential messages, as used by Parsec P2P.

Verified against a live Parsec 150-105c client: checks carry USERNAME "<remote ufrag>:<local ufrag>",
GOOG-NETWORK-INFO (0xC057), ICE-CONTROLLING, PRIORITY, MESSAGE-INTEGRITY (HMAC-SHA1 keyed with the
receiver's ice_pwd) and FINGERPRINT.
"""
import hmac
import hashlib
import ipaddress
import os
import struct
import zlib

MAGIC = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101

# The server Parsec's own host asks for its public address (the DLL's strings; its log
# shows "STUN reply from ...:3478" at every connection).
SERVER = ("stun.parsec.app", 3478)

MAPPED_ADDRESS = 0x0001
USERNAME = 0x0006
MESSAGE_INTEGRITY = 0x0008
XOR_MAPPED_ADDRESS = 0x0020
PRIORITY = 0x0024
USE_CANDIDATE = 0x0025
FINGERPRINT = 0x8028
ICE_CONTROLLED = 0x8029
ICE_CONTROLLING = 0x802A
GOOG_NETWORK_INFO = 0xC057


def is_stun(data):
    return len(data) >= 20 and data[0] < 2 and struct.unpack_from("!I", data, 4)[0] == MAGIC


def parse(data):
    mtype, length = struct.unpack_from("!HH", data, 0)
    txid = data[8:20]
    attrs, i = {}, 20
    while i + 4 <= 20 + length:
        t, n = struct.unpack_from("!HH", data, i)
        attrs[t] = data[i + 4:i + 4 + n]
        i += 4 + n + (-n % 4)
    return mtype, txid, attrs


def check_integrity(data, key):
    """Validate MESSAGE-INTEGRITY of a received message with `key` (the local ice_pwd)."""
    i = 20
    while i + 4 <= len(data):
        t, n = struct.unpack_from("!HH", data, i)
        if t == MESSAGE_INTEGRITY:
            hdr = bytearray(data[:i])
            struct.pack_into("!H", hdr, 2, i + 24 - 20)
            return hmac.compare_digest(hmac.new(key.encode(), bytes(hdr), hashlib.sha1).digest(),
                                       data[i + 4:i + 24])
        i += 4 + n + (-n % 4)
    return False


def _attr(t, value):
    return struct.pack("!HH", t, len(value)) + value + b"\0" * (-len(value) % 4)


def _xor_address(ip, port, txid):
    addr = ipaddress.ip_address(ip)
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    xport = port ^ (MAGIC >> 16)
    if addr.version == 4:
        xip = int(addr) ^ MAGIC
        return struct.pack("!BBHI", 0, 1, xport, xip)
    mask = struct.pack("!I", MAGIC) + txid
    xip = bytes(a ^ b for a, b in zip(addr.packed, mask))
    return struct.pack("!BBH", 0, 2, xport) + xip


def build(mtype, txid, attrs, key):
    """Serialize with MESSAGE-INTEGRITY (keyed with `key`) and FINGERPRINT appended."""
    body = b"".join(_attr(t, v) for t, v in attrs)
    hdr = struct.pack("!HHI", mtype, len(body) + 24, MAGIC) + txid
    mi = hmac.new(key.encode(), hdr + body, hashlib.sha1).digest()
    body += _attr(MESSAGE_INTEGRITY, mi)
    hdr = struct.pack("!HHI", mtype, len(body) + 8, MAGIC) + txid
    crc = (zlib.crc32(hdr + body) ^ 0x5354554E) & 0xFFFFFFFF
    body += _attr(FINGERPRINT, struct.pack("!I", crc))
    return hdr + body


def server_request():
    """A bare Binding Request for a public STUN server: (txid, bytes). The answer's
    mapped address is how this socket looks from the internet (our NAT's mapping)."""
    txid = os.urandom(12)
    return txid, struct.pack("!HHI", BINDING_REQUEST, 0, MAGIC) + txid


def mapped_address(attrs, txid):
    """(ip, port) from a Binding Success's XOR-MAPPED-ADDRESS (or legacy MAPPED-ADDRESS)."""
    v = attrs.get(XOR_MAPPED_ADDRESS)
    if v and len(v) >= 8:
        family, xport = struct.unpack_from("!xBH", v, 0)
        port = xport ^ (MAGIC >> 16)
        if family == 1:
            return str(ipaddress.IPv4Address(struct.unpack_from("!I", v, 4)[0] ^ MAGIC)), port
        mask = struct.pack("!I", MAGIC) + txid
        return str(ipaddress.IPv6Address(bytes(a ^ b for a, b in zip(v[4:20], mask)))), port
    v = attrs.get(MAPPED_ADDRESS)
    if v and len(v) >= 8:
        family, port = struct.unpack_from("!xBH", v, 0)
        raw = v[4:8] if family == 1 else v[4:20]
        return str(ipaddress.ip_address(raw)), port
    return None


def success_response(txid, src_ip, src_port, local_pwd):
    """Binding Success for a check we received; integrity keyed with our own ice_pwd."""
    return build(BINDING_SUCCESS, txid, [(XOR_MAPPED_ADDRESS, _xor_address(src_ip, src_port, txid))],
                 local_pwd)


def binding_request(local_ufrag, remote_ufrag, remote_pwd, tie_breaker,
                    priority=0x6E001EFF, controlling=False, use_candidate=False):
    """A connectivity check towards the remote candidate.

    `controlling=False` is the host/answerer side (ICE-CONTROLLED); the client/offerer
    is ICE-CONTROLLING and is the one that may nominate with USE-CANDIDATE.
    """
    txid = os.urandom(12)
    attrs = [
        (USERNAME, f"{remote_ufrag}:{local_ufrag}".encode()),
        (ICE_CONTROLLING if controlling else ICE_CONTROLLED, tie_breaker),
        (PRIORITY, struct.pack("!I", priority)),
    ]
    if use_candidate:
        attrs.append((USE_CANDIDATE, b""))
    return txid, build(BINDING_REQUEST, txid, attrs, remote_pwd)


if __name__ == "__main__":
    # Round trip: the success we build for a check decodes back to the address it names.
    for ip in ("203.0.113.7", "2001:db8::42"):
        tx = os.urandom(12)
        _, _, a = parse(success_response(tx, ip, 40123, "pwd"))
        assert mapped_address(a, tx) == (ip, 40123), mapped_address(a, tx)
    tx, req = server_request()
    assert is_stun(req) and parse(req)[:2] == (BINDING_REQUEST, tx) and len(req) == 20
    print("stun.py self-test OK (server request, XOR-MAPPED-ADDRESS v4/v6 round trip)")
