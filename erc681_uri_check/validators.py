from __future__ import annotations
import re
from urllib.parse import unquote_to_bytes
from .keccak import eip55_checksum
from .model import MAX_EXPONENT, MAX_MANTISSA_DIGITS


def is_allowed_uri_char(ch: str) -> bool:
    return 33 <= ord(ch) <= 126 and ch != '#'


def decode_percent_utf8(raw: str) -> str:
    if re.search(r'%(?![0-9a-fA-F]{2})', raw):
        raise ValueError('invalid-percent-encoding')
    try:
        value = unquote_to_bytes(raw).decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('invalid-utf8')
    return value


def parse_erc681_number(raw: str, signed: bool = False, bits: int = 256) -> int:
    m = re.fullmatch(r'([+-]?)([0-9]*)(?:\.([0-9]+))?(?:[eE]([0-9]+))?', raw)
    if not m or not (m.group(2) or m.group(3)):
        raise ValueError('invalid-number')
    sign, integer, frac, exponent = m.group(1), m.group(2), m.group(3) or '', (m.group(4) or '0').lstrip('0') or '0'
    too_large = len(exponent) > 3 or int(exponent) > MAX_EXPONENT
    exp = 0 if too_large else int(exponent)
    if not too_large and exp < len(frac):
        raise ValueError('fractional-number')
    if too_large or len(integer) + len(frac) > MAX_MANTISSA_DIGITS:
        raise ValueError('number-out-of-range')
    value = int(integer + frac) * 10 ** (exp - len(frac))
    if sign == '-':
        value = -value
    if not signed and sign == '-':
        raise ValueError('negative-number')
    lo, hi = (-(1 << (bits-1)), (1 << (bits-1))-1) if signed else (0, (1 << bits)-1)
    if not lo <= value <= hi:
        raise ValueError('number-out-of-range')
    return value


def validate_address(raw: str, structure_only: bool = False):
    if re.fullmatch(r'0x[0-9a-fA-F]{40}', raw):
        body = raw[2:]
        if not structure_only and any('a' <= c <= 'f' for c in body) and any('A' <= c <= 'F' for c in body):
            expected = eip55_checksum(raw)
            if raw != expected:
                return 'hex', ('error', 'eip55-checksum-mismatch', f'address {raw} fails EIP-55 checksum (expected {expected})')
        return 'hex', None
    labels = raw.split('.')
    if len(raw) <= 253 and len(labels) >= 2 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels) and re.fullmatch(r'(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])', labels[-1]):
        if any((x.startswith('0x') and len(x) >= 4) or (len(x) == 40 and x.isalnum()) for x in labels[:-1]):
            return 'ens', ('warning', 'ens-hex-lookalike', f"ENS name '{raw}' visually mimics a 0x hex address")
        return 'ens', None
    return None, ('error', 'invalid-address', f"invalid address '{raw}'")


def classify_param_key(key: str) -> str:
    if key.endswith(']') or key.startswith('(') or key in ('tuple', 'function') or re.fullmatch(r'u?fixed(?:[0-9]+x[0-9]+)?', key):
        return 'unsupported'
    if key in ('address', 'bool', 'string', 'bytes', 'uint', 'int'):
        return 'abi'
    m = re.fullmatch(r'(bytes|uint|int)([0-9]+)', key)
    if m and not m.group(2).startswith('0'):
        n = int(m.group(2)) if len(m.group(2)) < 4 else 9999
        if (m.group(1) == 'bytes' and 1 <= n <= 32) or (m.group(1) != 'bytes' and 8 <= n <= 256 and n % 8 == 0):
            return 'abi'
    return 'unknown'


def is_valid_dynamic_bytes(raw: str) -> bool:
    return re.fullmatch(r'0x(?:[0-9a-fA-F]{2})*', raw) is not None


def is_valid_fixed_bytes(raw: str, size: int) -> bool:
    return re.fullmatch(r'0x[0-9a-fA-F]{%d}' % (2 * size), raw) is not None
