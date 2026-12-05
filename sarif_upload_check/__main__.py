import argparse
import json
import sys

from . import InputError, check_file, scheme


def main() -> int:
    parser = argparse.ArgumentParser(description='Check selected SARIF upload properties offline.', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--mb', choices=('10000000', '10485760'), default='10485760')
    parser.add_argument('--source-root')
    parser.add_argument('files', nargs='+')
    args = parser.parse_args()
    if args.source_root is not None and scheme(args.source_root) is None:
        parser.error('--source-root must be an absolute URI without control characters')
    try:
        reports = [check_file(path, mb_limit=int(args.mb), source_root=args.source_root) for path in args.files]
    except InputError as exc:
        print(exc, file=sys.stderr)
        return 2
    counts = {s: sum(r.counts[s] for r in reports) for s in ('error', 'warning', 'info')}
    if args.json:
        print(json.dumps({'files': [r.to_dict() for r in reports], 'counts': counts}))
    else:
        for report in reports:
            output = report.format_text()
            if sys.stdout.encoding:
                output = output.encode(sys.stdout.encoding, errors='backslashreplace').decode(sys.stdout.encoding)
            print(output)
    return int(counts['error'] > 0)


if __name__ == '__main__':
    sys.exit(main())
