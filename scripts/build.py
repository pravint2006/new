#!/usr/bin/env python3
"""Bundle the application into a single executable Python archive."""

import argparse
from pathlib import Path
import shutil
import tempfile
import zipapp


def build(output):
    package = Path(__file__).resolve().parents[1] / "remediator"
    output = Path(output).resolve()
    if output.suffix != ".pyz":
        raise ValueError("Bundle output must have a .pyz extension")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="remediator-build-") as directory:
        staging = Path(directory)
        # Application sources and UI assets enter the archive. Configuration,
        # credentials, runtime databases, tests and Git history stay external.
        sources = list(package.rglob("*.py"))
        sources.extend(source for source in (package / "app" / "web").glob("*")
                       if source.suffix in {".html", ".css", ".js"})
        for source in sorted(sources):
            if source.is_symlink():
                raise ValueError("Application source must be a regular file")
            target = staging / "remediator" / source.relative_to(package)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        (staging / "__main__.py").write_text(
            "from remediator.app.cli import main\n\nraise SystemExit(main())\n",
            encoding="utf-8",
        )
        zipapp.create_archive(
            staging, target=output, interpreter="/usr/bin/env python3",
            compressed=True,
        )
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="dist/remediator.pyz")
    args = parser.parse_args()
    print(build(args.output))


if __name__ == "__main__":
    main()
