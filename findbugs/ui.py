"""Tiny, dependency-free terminal styling.

Honours the NO_COLOR convention (https://no-color.org) and disables colour when
stdout is not a TTY, so piping output into files or other tools stays clean.
"""

from __future__ import annotations

import os
import shutil
import sys

from findbugs.models import Severity

_ENABLED = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"

_CODES = {
    "reset": "0", "bold": "1", "dim": "2", "italic": "3", "under": "4",
    "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35",
    "cyan": "36", "white": "37", "grey": "90",
    "bred": "91", "bgreen": "92", "byellow": "93", "bblue": "94", "bmagenta": "95", "bcyan": "96",
}


def set_color(enabled: bool) -> None:
    global _ENABLED
    _ENABLED = enabled


def style(text: str, *names: str) -> str:
    if not _ENABLED or not names:
        return text
    seq = ";".join(_CODES[n] for n in names if n in _CODES)
    return f"\033[{seq}m{text}\033[0m"


_SEV_STYLE = {
    Severity.CRITICAL: ("bold", "bmagenta"),
    Severity.HIGH: ("bold", "bred"),
    Severity.MEDIUM: ("byellow",),
    Severity.LOW: ("bcyan",),
    Severity.INFO: ("grey",),
    Severity.NONE: ("grey",),
}


def sev(s: Severity) -> str:
    label = s.value.upper().ljust(8)
    return style(label, *_SEV_STYLE.get(s, ()))


def width() -> int:
    return max(60, min(shutil.get_terminal_size((100, 20)).columns, 120))


def rule(title: str = "", char: str = "─") -> str:
    w = width()
    if not title:
        return style(char * w, "grey")
    t = f" {title} "
    side = max(2, (w - len(t)) // 2)
    return style(char * side, "grey") + style(t, "bold", "bcyan") + style(char * (w - side - len(t)), "grey")


def box(lines: list[str], title: str = "") -> str:
    """Draw a rounded box around lines (ANSI-aware width)."""
    import re

    import textwrap

    strip = re.compile(r"\033\[[0-9;]*m")
    limit = width() - 4
    wrapped: list[str] = []
    for ln in lines:
        plain = strip.sub("", ln)
        if len(plain) > limit and plain == ln:  # wrap plain lines, keep their indent
            indent = " " * (len(ln) - len(ln.lstrip()) + (2 if ln.lstrip().startswith(("•", "-")) else 0))
            wrapped += textwrap.wrap(ln, limit, subsequent_indent=indent, break_long_words=True) or [""]
        elif len(plain) > limit:  # styled line: clip rather than break escape codes
            wrapped.append(plain[: limit - 1] + "…")
        else:
            wrapped.append(ln)
    lines = wrapped
    inner = min(limit, max([len(strip.sub("", ln)) for ln in lines] + [len(title) + 2, 20]))
    top = "╭" + ("─ " + title + " " if title else "") + "─" * (inner - (len(title) + 3 if title else 0) + 2) + "╮"
    out = [style(top, "grey")]
    for ln in lines:
        pad = inner - len(strip.sub("", ln))
        out.append(style("│ ", "grey") + ln + " " * pad + style(" │", "grey"))
    out.append(style("╰" + "─" * (inner + 2) + "╯", "grey"))
    return "\n".join(out)


def ok(msg: str) -> str:
    return style("✔ ", "bgreen") + msg


def warn(msg: str) -> str:
    return style("! ", "byellow") + msg


def err(msg: str) -> str:
    return style("✖ ", "bred") + msg


def info(msg: str) -> str:
    return style("› ", "bcyan") + msg


def eprint(*a: object) -> None:
    print(*a, file=sys.stderr)
