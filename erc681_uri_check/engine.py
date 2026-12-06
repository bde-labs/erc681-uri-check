from __future__ import annotations
import re
from .model import CHAIN_ID_MAX, RESERVED_KEYS, Finding, ParamRecord, UriRecord
from .validators import (is_allowed_uri_char, decode_percent_utf8, parse_erc681_number, validate_address, classify_param_key, is_valid_dynamic_bytes, is_valid_fixed_bytes)


def audit_uri(uri: str, file: str = '-', line: int = 1, structure_only: bool = False):
    record = UriRecord(file, line, uri)
    findings = []
    def add(code, message, severity='error'):
        findings.append(Finding(file, line, severity, code, message))
    def finish():
        record.valid = not any(f.severity == 'error' for f in findings)
        return record, findings
    if not all(map(is_allowed_uri_char, uri)):
        add('invalid-uri-char', 'URI contains a disallowed character')
        return finish()
    scheme, sep, rest = uri.partition(':')
    if not sep or scheme.lower() != 'ethereum':
        add('invalid-scheme', 'expected ethereum: scheme')
        return finish()
    head, has_query, query = rest.partition('?')
    address_chain, has_func, func = head.partition('/')
    target, has_chain, chain = address_chain.partition('@')
    if target.startswith('pay-'):
        record.pay_prefix = True
        target = target[4:]
    record.target = target
    prefix = re.match(r'^([A-Za-z0-9_]+)-(.+)$', target)
    if target.startswith('pay-') and record.pay_prefix:
        add('unknown-prefix', "unsupported ERC-681 prefix 'pay-'")
    elif prefix and (prefix.group(2).startswith(('0x', '0X')) or '.' not in target):
        add('unknown-prefix', f"unsupported ERC-681 prefix '{prefix.group(1)}-'")
    else:
        record.target_kind, issue = validate_address(target, structure_only)
        if issue:
            add(issue[1], issue[2], issue[0])
    if has_chain:
        if not re.fullmatch(r'[1-9][0-9]*', chain) or len(chain) > 20 or int(chain) > CHAIN_ID_MAX:
            add('invalid-chain-id', f"invalid chain_id '{chain}' (expected positive decimal integer)")
        else:
            record.chain_id = int(chain)
    else:
        add('missing-chain-id', 'chain_id omitted; client active network applies', 'warning')
    if has_func:
        if not func:
            add('empty-function-name', 'function name is empty')
        elif any(c in func for c in '@/?#&='):
            add('invalid-function-name', 'invalid function name')
        else:
            try:
                decoded = decode_percent_utf8(func)
                if any(ord(c) < 32 or ord(c) == 127 for c in decoded):
                    raise ValueError('invalid-utf8')
                record.function_name = decoded
            except ValueError as exc:
                code = 'invalid-percent-encoding' if str(exc) == 'invalid-percent-encoding' else 'invalid-function-name'
                add(code, 'invalid function name encoding')
    seen, first = set(), {}
    if has_query and not query:
        add('empty-query', 'query is empty')
    for segment in query.split('&') if has_query and query else []:
        if not segment:
            add('empty-parameter', 'empty parameter')
            continue
        raw_key, eq, raw = segment.partition('=')
        if not eq or '?' in segment:
            add('malformed-parameter', f"malformed parameter '{segment}'")
            continue
        if not raw_key:
            add('empty-parameter-key', 'parameter key is empty')
            continue
        try:
            key = decode_percent_utf8(raw_key)
        except ValueError as exc:
            code = 'invalid-percent-encoding' if str(exc) == 'invalid-percent-encoding' else 'unknown-parameter-key'
            add(code, f"invalid parameter key '{raw_key}'")
            continue
        param = ParamRecord(key, raw)
        record.params.append(param)
        if key in RESERVED_KEYS:
            if key in seen:
                add('duplicate-reserved-param', f"duplicate reserved parameter '{key}'")
            seen.add(key)
            kind = 'number'
        else:
            kind = classify_param_key(key)
            if kind == 'unsupported':
                add('unsupported-abi-type', f"complex ABI parameter type '{key}' is not supported in ERC-681 URLs")
                continue
            if kind == 'unknown':
                add('unknown-parameter-key', f"unknown parameter key '{key}'")
                continue
            if not has_func:
                add('abi-param-without-function', f"ABI parameter '{key}' is not allowed without a '/<function_name>'")
                continue
            if key.startswith(('uint', 'int')):
                kind = 'number'
        if kind == 'number':
            signed = key.startswith('int')
            suffix = key[3:] if signed else key[4:] if key.startswith('uint') else ''
            try:
                value = parse_erc681_number(raw, signed, int(suffix) if suffix else 256)
                param.normalized = str(value)
                if key in RESERVED_KEYS and key not in first:
                    first[key] = value
            except ValueError as exc:
                code = str(exc)
                message = f"parameter '{key}' has fractional value '{raw}'" if code == 'fractional-number' else f"parameter '{key}' has invalid numeric value '{raw}'"
                add(code, message)
        elif key == 'address':
            _, issue = validate_address(raw, structure_only)
            if issue:
                add(issue[1], issue[2], issue[0])
            else:
                param.normalized = raw
        elif key == 'string':
            try:
                if any(c in raw for c in '@/?#&='):
                    raise ValueError('invalid-value')
                value = decode_percent_utf8(raw)
                if any(ord(c) < 32 or ord(c) == 127 for c in value):
                    raise ValueError('invalid-value')
                param.normalized = value
            except ValueError as exc:
                add('invalid-percent-encoding' if str(exc) == 'invalid-percent-encoding' else 'invalid-abi-value', f"invalid value for ABI parameter '{key}'")
        else:
            valid = raw in ('true', 'false') if key == 'bool' else is_valid_dynamic_bytes(raw) if key == 'bytes' else is_valid_fixed_bytes(raw, int(key[5:]))
            if valid:
                param.normalized = raw
            else:
                add('invalid-abi-value', f"invalid value for ABI parameter '{key}'")
    if 'gas' in first and 'gasLimit' in first:
        g, gl = first['gas'], first['gasLimit']
        if g == gl:
            add('redundant-gas-params', f'both gas and gasLimit are set to {g}', 'warning')
        else:
            add('conflicting-gas-params', f'conflicting gas={g} and gasLimit={gl}')
    if record.function_name == 'transfer':
        non_reserved = [param.key for param in record.params if param.key not in RESERVED_KEYS]
        missing = [key for key in ('address', 'uint256') if key not in non_reserved]
        for key in missing:
            add('erc20-transfer-missing-param', f"ERC-20 /transfer call is missing required '{key}' parameter")
        if not missing and non_reserved != ['address', 'uint256']:
            got = ', '.join(non_reserved)
            add(
                'erc20-transfer-invalid-signature',
                f"ERC-20 /transfer call must have positional ABI parameters (address, uint256), got ({got})",
            )
        if first.get('value', 0) > 0:
            add('erc20-transfer-nonzero-value', f"ERC-20 /transfer call attaches non-zero native ETH value={first['value']}")
    return finish()


def audit_text(text: str, file: str = '-', structure_only: bool = False):
    records, findings = [], []
    for line, raw in enumerate(text.replace('\r\n', '\n').split('\n'), 1):
        if not raw.strip(' \t') or raw.lstrip(' \t').startswith('#'):
            continue
        record, issues = audit_uri(raw, file, line, structure_only)
        records.append(record)
        findings.extend(issues)
    return records, findings
