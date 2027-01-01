#!/usr/bin/env python3
"""Fingerprint verified portable releases predating the v1.8 updater.

Keep the original archives under <cache>/<tag>/<asset name>. Run manually:
  gh api --paginate --slurp 'repos/Aethersailor/SubConverter-Extended/releases?per_page=100' \
    | python3 scripts/ci/legacy_portable.py <cache> > crates/sce-update/legacy-programs.json
"""

import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def entries(path, names):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            return {name: archive.read("SubConverter-Extended/" + name) for name in names}
    with tarfile.open(path, "r:gz") as archive:
        return {
            name: archive.extractfile("SubConverter-Extended/" + name).read()
            for name in names
        }


def catalog(cache, pages):
    programs, launchers = {}, {}
    for release in (item for page in pages for item in page):
        tag = release["tag_name"]
        if release["draft"] or release["prerelease"] or not re.fullmatch(r"v1\.[0-7]\.\d+", tag):
            continue
        for asset in release["assets"]:
            name = asset["name"]
            match = re.fullmatch(
                rf"SubConverter-Extended-{re.escape(tag)}-(linux-(?:amd64|arm64|armv7)\.tar\.gz|windows-amd64\.zip)",
                name,
            )
            if not match:
                continue
            path = cache / tag / name
            if "sha256:" + sha256(path.read_bytes()) != asset["digest"]:
                raise ValueError(f"Release archive checksum mismatch for {name}")
            windows = path.suffix == ".zip"
            program = "subconverter.exe" if windows else "subconverter"
            scripts = ["start.ps1", "start.bat"] if windows else ["start.sh"]
            files = entries(path, [program, *scripts])
            platform = match[1].split(".")[0]
            programs.setdefault(platform, {})[sha256(files[program])] = tag
            for script in scripts:
                normalized = files[script].replace(b"\r\n", b"\n")
                launchers.setdefault(script, set()).add(sha256(normalized))
    return {
        "programs": programs,
        "launchers": {name: sorted(values) for name, values in launchers.items()},
    }


if __name__ == "__main__":
    print(json.dumps(catalog(Path(sys.argv[1]), json.load(sys.stdin)), indent=2, sort_keys=True))
