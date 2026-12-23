"""Check crates/argon2-wasm/vendor against Cargo.lock and THIRD_PARTY.json.

python3 tools/check_vendor.py              every locked crate is vendored once, and its .cargo-checksum.json and
                                           THIRD_PARTY.json record carry the checksum in Cargo.lock
python3 tools/check_vendor.py --registry   also download each .crate from static.crates.io, check its SHA-256
                                           against Cargo.lock and compare it file by file with the vendored copy
python3 tools/check_vendor.py --strict     fail, rather than warn, when cargo is not installed to show that no build
                                           compiles a manifest-only crate (CI passes it)

Standard library only (Python 3.11+). cargo itself checks the files against .cargo-checksum.json when it builds.
cargo vendor adds .cargo-checksum.json and leaves out a crate's top-level .gitattributes and .gitignore; nothing else
may differ.

Crates that THIRD_PARTY.json marks "vendored": "manifest only" are named by Cargo.lock but compiled by no build (they
serve libcrux's cfg(hax) and cfg(valgrind_ct_test) configurations, or features that are off). They hold only Cargo.toml,
identical to the .crate's, an empty src/lib.rs and a .cargo-checksum.json listing no files, which is all cargo needs
to resolve the lock file offline. When cargo is installed, `cargo tree` must show none of them for wasm32 or for the
usual build machines, so none can be compiled; every other crate must list its files in .cargo-checksum.json.
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / 'crates/argon2-wasm'
VENDOR = CRATE / 'vendor'
LEFT_OUT = {'.gitattributes', '.gitignore'}
STUB_FILES = {'Cargo.toml', 'src/lib.rs', '.cargo-checksum.json'}
TARGETS = ['wasm32-unknown-unknown', 'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu', 'x86_64-apple-darwin',
           'aarch64-apple-darwin', 'x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc']


def compiled():
    """name-version of every crate a build for TARGETS compiles (normal and build dependencies), or None without cargo."""
    if not shutil.which('cargo'):
        return None
    out = set()
    for target in TARGETS:
        tree = subprocess.run(['cargo', 'tree', '--offline', '--locked', '-e', 'normal,build', '--prefix', 'none', '--target', target],
                              cwd=CRATE, check=True, capture_output=True, text=True).stdout
        for line in tree.splitlines():
            name, version = line.split()[:2]
            out.add(f'{name}-{version.removeprefix("v")}')
    return out


def main():
    registry = '--registry' in sys.argv[1:]
    strict = '--strict' in sys.argv[1:]
    lock = tomllib.loads((CRATE / 'Cargo.lock').read_text())
    locked = {f'{p["name"]}-{p["version"]}': p for p in lock['package'] if 'source' in p}
    records = {f'{r["name"]}-{r["version"]}': r for r in json.loads((ROOT / 'THIRD_PARTY.json').read_text())['items']}
    vendored = {p.name for p in VENDOR.iterdir() if p.is_dir()}
    problems = [f'vendor/{d}: not in Cargo.lock' for d in sorted(vendored - set(locked))]
    problems += [f'{k}: in Cargo.lock but not vendored' for k in sorted(set(locked) - vendored)]
    problems += [f'{k}: in Cargo.lock but not in THIRD_PARTY.json' for k in sorted(set(locked) - set(records))]
    stubs = {k for k, r in records.items() if r.get('vendored') == 'manifest only'}
    built = compiled()
    if built is None and strict:
        problems.append('cargo not found: cannot check that the manifest-only crates are never compiled (--strict)')
    elif built is None:
        print('cargo not found: not checked that the manifest-only crates are never compiled', file=sys.stderr)
    else:
        problems += [f'{k}: marked manifest only, but a build compiles it' for k in sorted(stubs & built)]
    for key, package in sorted(locked.items()):
        if key not in vendored or key not in records:
            continue
        checksum = package['checksum']
        if package['source'] != 'registry+https://github.com/rust-lang/crates.io-index':
            problems.append(f'{key}: source {package["source"]} is not crates.io')
        cargo_checksum = json.loads((VENDOR / key / '.cargo-checksum.json').read_text())
        if cargo_checksum['package'] != checksum:
            problems.append(f'{key}: .cargo-checksum.json does not carry the Cargo.lock checksum')
        if records[key].get('artefact_sha256') != checksum:
            problems.append(f'{key}: THIRD_PARTY.json does not carry the Cargo.lock checksum')
        stub = key in stubs
        local_files = {p.relative_to(VENDOR / key).as_posix() for p in (VENDOR / key).rglob('*') if p.is_file()}
        if stub and (local_files != STUB_FILES or cargo_checksum['files'] or (VENDOR / key / 'src/lib.rs').read_bytes()):
            problems.append(f'{key}: a manifest-only crate holds exactly Cargo.toml, an empty src/lib.rs and a .cargo-checksum.json without files')
        if not stub and not cargo_checksum['files']:
            problems.append(f'{key}: .cargo-checksum.json lists no files, but THIRD_PARTY.json does not mark it manifest only')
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
            if stub:
                if local['Cargo.toml'].read_bytes() != upstream.get('Cargo.toml'):
                    problems.append(f'{key}: Cargo.toml differs from the .crate')
                continue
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
    print(f'{len(locked)} vendored crates ({len(stubs)} manifest only) match Cargo.lock' + (' and their crates.io packages' if registry else '')
          + ('' if built is None else f'; a build compiles {len(built & set(locked))} of them, none manifest only'))


main()
