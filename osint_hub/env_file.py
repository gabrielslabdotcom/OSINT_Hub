"""Update single values in the repo `.env` without disturbing anything else in it."""

from __future__ import annotations

import os
import re
import tempfile
import threading
from pathlib import Path

_LOCK = threading.Lock()
_PLAIN = re.compile(r"[A-Za-z0-9_./:@+=,~-]*")


def _format(value: str) -> str:
    if _PLAIN.fullmatch(value):
        return value
    if not value.isprintable() or "'" in value or "\\" in value:
        raise ValueError("The value contains characters that cannot be saved.")
    # Single quotes stop dotenv from expanding ${NAME} inside the value.
    return f"'{value}'"


def update_env_file(path: Path, changes: dict[str, str]) -> None:
    """Set each name in `changes`. An empty value stays in the file, so it also
    overrides a variable of the same name exported by the shell."""
    lines_for = {name: f"{name}={_format(value)}" for name, value in changes.items()}
    with _LOCK:
        path = path.resolve()  # keep a symlinked .env a symlink
        existing = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
        out: list[str] = []
        written: set[str] = set()
        for line in existing:
            match = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
            name = match.group(1) if match else None
            if name not in lines_for:
                out.append(line)
            elif name not in written:
                out.append(lines_for[name])
                written.add(name)
        out.extend(line for name, line in lines_for.items() if name not in written)

        # mkstemp files are private to the owner, and the swap never leaves half a file.
        fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".env.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("\n".join(out) + "\n")
            os.replace(temp, path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
