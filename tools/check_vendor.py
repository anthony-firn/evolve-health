"""Check crates/argon2-wasm/vendor against Cargo.lock and THIRD_PARTY.json.

python3 tools/check_vendor.py              every locked crate is vendored once, and its .cargo-checksum.json and
                                           THIRD_PARTY.json record carry the checksum in Cargo.lock
python3 tools/check_vendor.py --registry   also download each .crate from static.crates.io, check its SHA-256
                                           against Cargo.lock and compare it file by file with the vendored copy

Standard library only (Python 3.11+). cargo itself checks the files against .cargo-checksum.json when it builds.
cargo vendor adds .cargo-checksum.json and leaves out a crate's top-level .gitattributes and .gitignore; nothing else
may differ.
"""
import hashlib
import io
import json
import os
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / 'crates/argon2-wasm'
VENDOR = CRATE / 'vendor'
LEFT_OUT = {'.gitattributes', '.gitignore'}


def main():
    registry = '--registry' in sys.argv[1:]
    lock = tomllib.loads((CRATE / 'Cargo.lock').read_text())
    locked = {f'{p["name"]}-{p["version"]}': p for p in lock['package'] if 'source' in p}
    records = {f'{r["name"]}-{r["version"]}': r for r in json.loads((ROOT / 'THIRD_PARTY.json').read_text())['items']}
    vendored = {p.name for p in VENDOR.iterdir() if p.is_dir()}
    problems = [f'vendor/{d}: not in Cargo.lock' for d in sorted(vendored - set(locked))]
    problems += [f'{k}: in Cargo.lock but not vendored' for k in sorted(set(locked) - vendored)]
    problems += [f'{k}: in Cargo.lock but not in THIRD_PARTY.json' for k in sorted(set(locked) - set(records))]
    for key, package in sorted(locked.items()):
        if key not in vendored or key not in records:
            continue
        checksum = package['checksum']
        if package['source'] != 'registry+https://github.com/rust-lang/crates.io-index':
            problems.append(f'{key}: source {package["source"]} is not crates.io')
        if json.loads((VENDOR / key / '.cargo-checksum.json').read_text())['package'] != checksum:
            problems.append(f'{key}: .cargo-checksum.json does not carry the Cargo.lock checksum')
        if records[key].get('artefact_sha256') != checksum:
            problems.append(f'{key}: THIRD_PARTY.json does not carry the Cargo.lock checksum')
        if registry:
            url = f'https://static.crates.io/crates/{package["name"]}/{key}.crate'
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != checksum:
                problems.append(f'{key}: {url} does not have the Cargo.lock checksum')
                continue
            upstream = {}
            with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
                for member in tar.getmembers():
                    if member.isfile():
                        upstream[member.name.split('/', 1)[1]] = tar.extractfile(member).read()
            local = {p.relative_to(VENDOR / key).as_posix(): p for p in (VENDOR / key).rglob('*') if p.is_file()}
            local.pop('.cargo-checksum.json')
            for name in sorted(set(upstream) | set(local)):
                if name not in local and name in LEFT_OUT:
                    continue
                if name not in local:
                    problems.append(f'{key}: {name} is in the .crate but not vendored')
                elif name not in upstream:
                    problems.append(f'{key}: {name} is vendored but not in the .crate')
                elif local[name].read_bytes() != upstream[name]:
                    problems.append(f'{key}: {name} differs from the .crate')
    for problem in problems:
        print(f'::error::{problem}' if os.environ.get('GITHUB_ACTIONS') else problem, file=sys.stderr)
    if problems:
        sys.exit(1)
    print(f'{len(locked)} vendored crates match Cargo.lock' + (' and their crates.io packages' if registry else ''))


main()
