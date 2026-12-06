from __future__ import annotations
import json
import sys
from dataclasses import asdict
from .engine import audit_text
from .model import MAX_BYTES


def format_json_report(payload):
    return json.dumps(payload, indent=2, ensure_ascii=False) + '\n'


def format_text_report(payload):
    lines = [f"{f['file']}:{f['line']} {'ERROR' if f['severity'] == 'error' else 'WARN'} {f['code']}: {f['message']}" for f in payload['findings']]
    lines.append(f"{'OK' if payload['ok'] else 'FAIL'} files={payload['files']} uris={payload['uris']} errors={payload['errors']} warnings={payload['warnings']}")
    return '\n'.join(lines) + '\n'


def run_cli(argv, reader=None, stdin_text=None):
    paths, flags, end = [], set(), False
    for arg in argv:
        if not end and arg == '--':
            end = True
        elif not end and arg in ('--json', '--structure-only'):
            if arg in flags:
                return 2, '', f'usage error: duplicate option {arg}\n'
            flags.add(arg)
        elif not arg or (not end and arg.startswith('-') and arg != '-'):
            return 2, '', f'usage error: invalid argument {arg}\n'
        else:
            paths.append(arg)
    if not paths or paths.count('-') > 1:
        return 2, '', 'usage error: provide files and at most one stdin\n'
    records, findings = [], []
    for path in paths:
        try:
            if path == '-':
                data = stdin_text if stdin_text is not None else sys.stdin.buffer.read(MAX_BYTES + 1)
            elif reader is not None:
                data = reader(path)
            else:
                with open(path, 'rb') as stream:
                    data = stream.read(MAX_BYTES + 1)
            if isinstance(data, str):
                data = data.encode('utf-8')
            if len(data) > MAX_BYTES:
                raise ValueError('input exceeds size limit')
            if b'\0' in data:
                raise ValueError('NUL byte in input')
            content = data.decode('utf-8')
        except (OSError, ValueError, UnicodeError) as exc:
            return 2, '', f'input error: {path}: {exc}\n'
        recs, issues = audit_text(content, path, '--structure-only' in flags)
        records.extend(recs)
        findings.extend(sorted(issues, key=lambda f: (f.line, 0 if f.severity == 'error' else 1, f.code, f.message)))
    errors = sum(f.severity == 'error' for f in findings)
    payload = dict(ok=errors == 0, files=len(paths), uris=len(records), errors=errors, warnings=len(findings)-errors, records=[asdict(r) for r in records], findings=[asdict(f) for f in findings])
    return (1 if errors else 0), (format_json_report(payload) if '--json' in flags else format_text_report(payload)), ''


def main(argv=None):
    code, out, err = run_cli(sys.argv[1:] if argv is None else argv)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code
