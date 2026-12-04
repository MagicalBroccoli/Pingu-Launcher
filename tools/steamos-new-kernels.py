#!/usr/bin/env python3
"""Lists the SteamOS kernels that Valve built since a point in time.

The scheduled workflow `steamos-kernels.yml` gives it the date of the last release and opens a
pull request with an empty commit for every kernel it prints, so that the next changelog says
which SteamOS kernels were added. A kernel counts as new when its package was built at or after
that time. The release workflow builds a module for every kernel build in Valve's channels
(`steamos-prebuilt.py --list`), so nothing else has to change for a kernel to be supported.

The output is JSON: one entry per kernel version, with the channels that carry it and the
subject and body of its commit.
"""

import argparse
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# steamos-prebuilt.py is part of the module build digest, so it is imported and never edited for this.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location(
    "steamos_prebuilt", ROOT / "tools" / "steamos-prebuilt.py"
)
prebuilt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prebuilt)


def parse_since(value: str) -> int:
    """Seconds since the epoch from a number or an ISO 8601 date (UTC when it has no zone)."""
    try:
        return int(value)
    except ValueError:
        stamp = datetime.datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=datetime.timezone.utc)
        return int(stamp.timestamp())


def series_version(series: str) -> tuple[int, int]:
    """(6, 18) for the series name 618."""
    return int(series[0]), int(series[1:])


def subject(version: str) -> str:
    return f"feat(steamos): add support for SteamOS kernel {version}"


def new_kernels(
    databases: dict[str, dict[str, dict[str, str]]], series: list[str], since: int
) -> list[dict]:
    """The kernel versions of `databases` (repository name to its packages) built since `since`."""
    found: dict[str, dict] = {}
    for repo, packages in databases.items():
        for name in series:
            kernel = packages.get(f"linux-neptune-{name}")
            if kernel is None or f"linux-neptune-{name}-headers" not in packages:
                continue
            built = int(kernel["BUILDDATE"])
            if built < since:
                continue
            entry = found.setdefault(
                kernel["VERSION"],
                {
                    "version": kernel["VERSION"],
                    "series": name,
                    "repos": [],
                    "built": built,
                },
            )
            entry["repos"].append(repo)
    kernels = []
    for entry in sorted(found.values(), key=lambda item: item["built"]):
        built = datetime.datetime.fromtimestamp(entry["built"], datetime.timezone.utc)
        entry["built"] = built.strftime("%Y-%m-%d")
        entry["subject"] = subject(entry["version"])
        entry["body"] = (
            f"Valve ships linux-neptune-{entry['series']} {entry['version']} in "
            f"{', '.join(entry['repos'])} (built {entry['built']}). The release workflow builds "
            "and embeds a pingu_policy module for every kernel build that Valve's channels "
            "list when a release is made."
        )
        kernels.append(entry)
    return kernels


def unlisted_series(
    databases: dict[str, dict[str, dict[str, str]]], series: list[str]
) -> list[str]:
    """Series that the channels ship, at the oldest supported kernel or newer, but `series` lacks."""
    oldest = series_version(min(series, key=series_version))
    names = {
        match[1]
        for packages in databases.values()
        for name in packages
        if (match := re.fullmatch(r"linux-neptune-(\d+)", name))
    }
    return sorted(
        (
            name
            for name in names
            if name not in series and series_version(name) >= oldest
        ),
        key=series_version,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--since",
        type=parse_since,
        required=True,
        help="only kernels built at or after this time (epoch seconds or an ISO 8601 date)",
    )
    parser.add_argument("--series", nargs="+", default=list(prebuilt.DEFAULT_SERIES))
    parser.add_argument("--repo", nargs="+", default=list(prebuilt.DEFAULT_REPOS))
    parser.add_argument(
        "--cache",
        type=Path,
        default=ROOT / ".work" / "steamos" / "packages",
        help="where the repository databases are kept",
    )
    arguments = parser.parse_args()

    databases = {
        repo: prebuilt.read_database(repo, arguments.cache / repo)
        for repo in arguments.repo
    }
    for name in unlisted_series(databases, arguments.series):
        print(
            f"warning: linux-neptune-{name} is in Valve's channels but not in DEFAULT_SERIES of "
            "tools/steamos-prebuilt.py, so no module is built for it",
            file=sys.stderr,
        )
    print(
        json.dumps(
            {"kernels": new_kernels(databases, arguments.series, arguments.since)},
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
