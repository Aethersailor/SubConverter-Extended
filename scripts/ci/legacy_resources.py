#!/usr/bin/env python3
"""Index factory templates by the exact service binary of each v1 release.

Use the same verified archive cache and paginated release metadata as
legacy_portable.py. Redirect stdout to crates/sce-update/legacy-resources.json.
"""
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile

from legacy_portable import sha256


def inventory(path):
    root = "SubConverter-Extended/"
    binary = root + ("subconverter.exe" if path.suffix == ".zip" else "subconverter")
    base = root + "base/"

    def wanted(name):
        return name == binary or name.startswith((base + "base/", base + "snippets/"))

    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            hashes = {
                entry.filename: sha256(archive.read(entry))
                for entry in archive.infolist()
                if not entry.is_dir() and wanted(entry.filename)
            }
    else:
        with tarfile.open(path, "r|gz") as archive:
            hashes = {
                entry.name: sha256(archive.extractfile(entry).read())
                for entry in archive
                if entry.isfile() and wanted(entry.name)
            }
    program = hashes.pop(binary)
    return program, {k[len(base):]: v for k, v in hashes.items()}


def catalog(cache, pages):
    programs, sets = {}, []
    for release in sorted((row for page in pages for row in page), key=lambda r: r["tag_name"]):
        tag = release["tag_name"]
        if release["draft"] or release["prerelease"] or not re.fullmatch(r"v1\.\d+\.\d+", tag):
            continue
        for asset in sorted(release["assets"], key=lambda a: a["name"]):
            name = asset["name"]
            if not re.fullmatch(
                rf"SubConverter-Extended-{re.escape(tag)}-(linux-(amd64|arm64|armv7)\.tar\.gz|windows-amd64\.zip)",
                name,
            ):
                continue
            path = cache / tag / name
            if "sha256:" + sha256(path.read_bytes()) != asset["digest"]:
                raise ValueError(f"Release archive checksum mismatch for {name}")
            service, files = inventory(path)
            if files not in sets:
                sets.append(files)
            index = sets.index(files)
            if programs.setdefault(service, index) != index:
                raise ValueError(f"Ambiguous factory resources in {name}")
    return {"programs": programs, "sets": sets}


if __name__ == "__main__":
    print(json.dumps(catalog(Path(sys.argv[1]), json.load(sys.stdin)), indent=2, sort_keys=True))
