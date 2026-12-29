"""Stage factory resources without copying a running instance's data."""

import hashlib
import json
from pathlib import Path
import shutil
import sys


def stage_base(destination: Path, *, portable: bool = False) -> None:
    root = Path(__file__).resolve().parents[2]
    destination.mkdir(parents=True, exist_ok=True)
    directories = {destination}
    resources = {}
    for line in (root / ".dockerignore").read_text(encoding="utf-8").splitlines():
        if line.startswith("!base/"):
            relative = line.removeprefix("!base/")
        elif line.startswith("!resources/package-defaults/"):
            relative = line.removeprefix("!resources/package-defaults/")
        else:
            continue
        source = root / line[1:]
        target = destination / relative
        if target.parent not in directories:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.parent.chmod(0o755)
            directories.add(target.parent)
        shutil.copy2(source, target)
        if portable:
            resources[relative] = hashlib.sha256(target.read_bytes()).hexdigest()
    destination.chmod(0o755)
    if portable:
        # Record factory copies only, never enumerate a live user's base/.
        (destination.parent / "BASE-RESOURCES.json").write_text(
            json.dumps(resources, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


def stage_compat_runtime(package: Path) -> None:
    # The released v1.16.2 updater extracts only this directory. It rejects
    # archive links, so the payload must be able to run independently.
    runtime = package / "SCE-RUNTIME"
    runtime.mkdir()
    for entry in package.iterdir():
        if entry.is_dir():
            if entry != runtime and entry.name != "base":
                shutil.copytree(entry, runtime / entry.name)
        elif entry.name == "BUILD-INFO.json" or entry.name.startswith("subconverter") or entry.suffix.lower() in (".dll", ".so"):
            shutil.copy2(entry, runtime)
    stage_base(runtime / "base", portable=True)
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root / "bridge/cmd/portable-updater/base-v1.16.1.json", runtime / "BASE-V1.16.1.json")
    (runtime / "PORTABLE-LAYOUT").write_bytes(b"1\n")


if __name__ == "__main__":
    if sys.argv[2:] == ["--compat-1.16.2"]:
        stage_compat_runtime(Path(sys.argv[1]))
    else:
        stage_base(Path(sys.argv[1]), portable=sys.argv[2:] == ["--portable"])
