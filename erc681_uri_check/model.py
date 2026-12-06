from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

MAX_BYTES = 1_000_000
UINT256_MAX = (1 << 256) - 1
CHAIN_ID_MAX = (1 << 64) - 1
MAX_EXPONENT = 100
MAX_MANTISSA_DIGITS = 100
RESERVED_KEYS = frozenset(('value', 'gas', 'gasLimit', 'gasPrice'))

class InputError(Exception):
    pass

@dataclass
class Finding:
    file: str
    line: int
    severity: str
    code: str
    message: str

@dataclass
class ParamRecord:
    key: str
    raw: str
    normalized: Optional[str] = None

@dataclass
class UriRecord:
    file: str
    line: int
    uri: str
    pay_prefix: bool = False
    target: str = ''
    target_kind: Optional[str] = None
    chain_id: Optional[int] = None
    function_name: Optional[str] = None
    params: list = field(default_factory=list)
    valid: bool = True
