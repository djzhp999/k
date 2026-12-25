"""Small LZSS block codec used for M1b payload compression.

Format: token 0 = literal (followed by one byte); token 1 = match
(length u16le, distance u16le). Decompression stops when the expected
output size is reached.
"""
from __future__ import annotations
import struct


class LzssError(ValueError):
    pass


def compress(data: bytes) -> bytes | None:
    n = len(data)
    if n < 3:
        return None
    last: dict[bytes, int] = {}
    out = bytearray()
    i = 0
    while i < n:
        if i + 2 < n:
            key = data[i:i + 3]
            j = last.get(key)
            if j is not None and 0 < i - j <= 65535:
                length = 3
                while (length < 65535 and i + length < n and
                       data[j + length] == data[i + length]):
                    length += 1
                if length >= 4:
                    out.append(1)
                    out += struct.pack("<HH", length, i - j)
                    for k in range(i, min(i + length, n - 2)):
                        last[data[k:k + 3]] = k
                    i += length
                    continue
        out.append(0)
        out.append(data[i])
        if i + 2 < n:
            last[data[i:i + 3]] = i
        i += 1
    if len(out) >= n:
        return None
    return bytes(out)


def decompress(src: bytes, out_size: int) -> bytes:
    out = bytearray()
    i = 0
    while i < len(src):
        token = src[i]
        i += 1
        if token == 0:
            if i >= len(src):
                raise LzssError("truncated literal")
            out.append(src[i])
            i += 1
        elif token == 1:
            if i + 4 > len(src):
                raise LzssError("truncated match")
            length, dist = struct.unpack_from("<HH", src, i)
            i += 4
            if length < 3 or dist == 0 or dist > len(out) or len(out) + length > out_size:
                raise LzssError("invalid match")
            for _ in range(length):
                out.append(out[-dist])
        else:
            raise LzssError("unknown token")
    if len(out) != out_size:
        raise LzssError("output size mismatch")
    return bytes(out)
