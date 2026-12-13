#!/usr/bin/env python3
"""Run every page's check.py and check.py --crypto in place.

python3 verify_all.py [--python PY] [--json FILE] [ID ...]

PY (default: this interpreter) must already have the pinned packages in catalog.json; nothing is
installed. Per page and mode the status is `pass`, `fail` (non-zero exit), or `missing-prerequisite`
(a pinned package, a tool such as openssl, or the Python version is absent; the check is not run).
The exit status is 0 only if every selected check passed.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROBE = ('import json,sys\nfrom importlib.metadata import version, PackageNotFoundError\n'
         'def v(n):\n try: return version(n)\n except PackageNotFoundError: return None\n'
         'print(json.dumps({"python": list(sys.version_info[:3]), "packages": {n: v(n) for n in sys.argv[1:]}}))')


def missing(page, mode, env):
    pre = page['prerequisites']
    lacking = [t for t in pre['tools'][mode] if not shutil.which(t)]
    if tuple(env['python']) < tuple(int(x) for x in pre['python'].lstrip('>=').split('.')):
        lacking.append('python' + pre['python'])
    if mode == 'crypto' or not pre['baseline_stdlib_only']:
        lacking += [r for r in pre['requirements'] if env['packages'][r.split('==')[0]] != r.split('==')[1]]
    return lacking


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('ids', nargs='*')
    ap.add_argument('--python', default=sys.executable)
    ap.add_argument('--json', type=Path, help='write full results (checker output included) here')
    args = ap.parse_args()
    pages = json.loads((HERE / 'catalog.json').read_text())['pages']
    unknown = set(args.ids) - {p['id'] for p in pages}
    if unknown:
        raise SystemExit('unknown ids: ' + ', '.join(sorted(unknown)))
    pages = [p for p in pages if not args.ids or p['id'] in args.ids]
    names = sorted({r.split('==')[0] for p in pages for r in p['prerequisites']['requirements']})
    env = json.loads(subprocess.run([args.python, '-c', PROBE, *names], capture_output=True, text=True, check=True).stdout)
    results = {'python': args.python, 'python_version': env['python'], 'openssl': shutil.which('openssl'), 'pages': []}
    for p in pages:
        rec = {'id': p['id']}
        for mode in ('baseline', 'crypto'):
            lacking = missing(p, mode, env)
            if lacking:
                rec[mode] = {'status': 'missing-prerequisite', 'missing': lacking}
                continue
            r = subprocess.run([args.python, '-I', '-B', 'check.py'] + (['--crypto'] if mode == 'crypto' else []),
                               cwd=HERE / p['id'], capture_output=True, text=True, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
            rec[mode] = {'status': 'pass' if r.returncode == 0 else 'fail', 'returncode': r.returncode,
                         'stdout': r.stdout, 'stderr': r.stderr[-3000:]}
        results['pages'].append(rec)
        print(f"{p['id']:22} baseline={rec['baseline']['status']:22} crypto={rec['crypto']['status']}", flush=True)
        for mode in ('baseline', 'crypto'):
            if rec[mode]['status'] == 'fail':
                print(rec[mode]['stderr'].strip().splitlines()[-1] if rec[mode]['stderr'].strip() else '(no stderr)', flush=True)
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + '\n')
    sys.exit(0 if all(r[m]['status'] == 'pass' for r in results['pages'] for m in ('baseline', 'crypto')) else 1)


if __name__ == '__main__':
    main()
