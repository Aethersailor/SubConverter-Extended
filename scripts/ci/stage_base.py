"""Stage factory resources without copying a running instance's data."""

from pathlib import Path
import shutil
import sys


def stage_base(destination: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    destination.mkdir(parents=True, exist_ok=True)
    directories = {destination}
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
    destination.chmod(0o755)


if __name__ == "__main__":
    stage_base(Path(sys.argv[1]))
