# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Minimal DNS query encoding/decoding (RFC 1035), stdlib only."""

import struct

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "NULL": 10, "TXT": 16, "AAAA": 28}
MAX_LABEL = 63
MAX_NAME = 253


def check_name(qname: str) -> str:
    name = qname.rstrip(".").lower()
    if not name or len(name) > MAX_NAME:
        raise ValueError(f"invalid DNS name length: {len(name)}")
    for label in name.split("."):
        if not 0 < len(label) <= MAX_LABEL:
            raise ValueError(f"invalid DNS label {label!r}")
        if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in label):
            raise ValueError(f"invalid DNS label {label!r}")
    return name


def encode_query(qname: str, qtype: str, txid: int) -> bytes:
    """One standard query, recursion desired, class IN."""
    name = check_name(qname)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + body + struct.pack("!HH", QTYPES[qtype], 1)


def response_rcode(packet: bytes, txid: int) -> int | None:
    """RCODE of a response matching `txid`, or None if it is not one."""
    if len(packet) < 12:
        return None
    rid, flags = struct.unpack("!HH", packet[:4])
    if rid != txid & 0xFFFF or not flags & 0x8000:
        return None
    return flags & 0x000F
