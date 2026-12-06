from __future__ import annotations

_MASK = (1 << 64) - 1
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_RC = (0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8a, 0x88, 0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008)


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(1)
    padded.extend(b'\0' * ((rate - len(padded) % rate) % rate))
    padded[-1] |= 128
    a = [0] * 25
    for start in range(0, len(padded), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(padded[start + 8*i:start + 8*i + 8], 'little')
        for rc in _RC:
            c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
            d = [c[(x-1)%5] ^ ((c[(x+1)%5] << 1 | c[(x+1)%5] >> 63) & _MASK) for x in range(5)]
            a = [v ^ d[i%5] for i, v in enumerate(a)]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    v, n = a[x+5*y], _ROT[x][y]
                    b[y + 5*((2*x+3*y)%5)] = ((v << n) | (v >> (64-n))) & _MASK
            a = [b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]) for y in range(5) for x in range(5)]
            a[0] ^= rc
    return b''.join(v.to_bytes(8, 'little') for v in a)[:32]


def eip55_checksum(address: str) -> str:
    body = address[2:].lower()
    digest = keccak256(body.encode('ascii')).hex()
    return '0x' + ''.join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(body))
