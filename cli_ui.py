"""Console-only presentation helpers for the phishing triage CLI."""

from __future__ import annotations

import ctypes
import logging
import os
import re
import shutil
import sys
from typing import Any


_COLORS = {
    "blue": "\033[94m",
    "cyan": "\033[96m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
}
_RESET = "\033[0m"
_VERDICT_COLORS = {
    "LOW RISK": "green",
    "SUSPICIOUS": "yellow",
    "HIGH-RISK PHISHING": "red",
}
_VERDICT_PATTERN = re.compile(
    "|".join(re.escape(label) for label in sorted(_VERDICT_COLORS, key=len, reverse=True)),
    re.IGNORECASE,
)
_WINDOWS_ANSI_STATUS: dict[str, bool] = {}


def _enable_windows_ansi(stream: Any) -> bool:
    target_name = "stderr" if stream is sys.stderr else "stdout"
    if target_name in _WINDOWS_ANSI_STATUS:
        return _WINDOWS_ANSI_STATUS[target_name]
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetStdHandle.argtypes = [ctypes.c_ulong]
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        kernel32.GetConsoleMode.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint),
        ]
        kernel32.GetConsoleMode.restype = ctypes.c_int
        kernel32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.SetConsoleMode.restype = ctypes.c_int
        standard_handle = -12 if target_name == "stderr" else -11
        handle = kernel32.GetStdHandle(ctypes.c_ulong(standard_handle).value)
        mode = ctypes.c_uint()
        enabled = bool(
            handle
            and kernel32.GetConsoleMode(handle, ctypes.byref(mode))
            and (
                mode.value & 0x0004
                or kernel32.SetConsoleMode(handle, mode.value | 0x0004)
            )
        )
    except (AttributeError, OSError, TypeError, ValueError, ctypes.ArgumentError):
        enabled = False
    _WINDOWS_ANSI_STATUS[target_name] = enabled
    return enabled


def _supports_ansi(stream: Any) -> bool:
    try:
        if not stream.isatty() or os.environ.get("NO_COLOR") is not None:
            return False
    except (AttributeError, OSError, ValueError):
        return False
    if os.environ.get("TERM", "").casefold() == "dumb":
        return False
    if os.name == "nt":
        return _enable_windows_ansi(stream)
    return True


def colorize(text: str, color: str, stream: Any = None) -> str:
    target = sys.stdout if stream is None else stream
    code = _COLORS.get(color)
    if code is None or not _supports_ansi(target):
        return text
    return f"{code}{text}{_RESET}"


def style_verdicts(text: str, stream: Any = None) -> str:
    def replace(match: re.Match[str]) -> str:
        label = match.group(0).upper()
        return colorize(match.group(0), _VERDICT_COLORS[label], stream)

    return _VERDICT_PATTERN.sub(replace, text)


def print_banner(keyword_count: int, yara_count: int, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    lines = [
        [(".=========.", "blue"), ("     ", "blue"), ("____  _   _ ___ ____  _   _", "red")],
        [(r"|  .-----.  |", "blue"), ("   ", "blue"), (r"|  _ \| | | |_ _/ ___|| | | |", "blue")],
        [(r"| /  .-.  \ |", "red"), ("   ", "red"), (r"| |_) | |_| || |\___ \| |_| |", "red")],
        [("| | ", "blue"), ("( J )", "red"), (" | |   ", "blue"), ("|  __/|  _  || | ___) |  _  |", "blue")],
        [(r" \ \ '-' / /", "blue"), ("    ", "blue"), ("|_|   |_| |_|___|____/|_| |_|", "red")],
        [("  '.'---'.'          SOC ", "blue"), ("EMAIL & ARTIFACT TRIAGE", "red")],
        [
            ("    '---'    =[ dev: Abikenlu Enoch (", "blue"),
            ("@Eximius", "red"),
            (") | v3.x ]=", "blue"),
        ],
        [
            ("             LinkedIn: ", "blue"),
            ("https://www.linkedin.com/in/enoch-abikenlu/", "red"),
        ],
        [
            ("             GitHub: ", "blue"),
            ("https://github.com/CyberTitan1", "red"),
        ],
        [
            ("             ", "blue"),
            ("=[", "red"),
            (f" {keyword_count} keyword set(s)", "blue"),
            (" | ", "red"),
            (f"{yara_count} YARA rule(s) ", "blue"),
            ("]=", "red"),
        ],
    ]
    try:
        width = shutil.get_terminal_size(fallback=(80, 24)).columns
    except OSError:
        width = 80
    for segments in lines:
        visible_line = "".join(text for text, _ in segments)
        padding = max((width - len(visible_line)) // 2, 0)
        target.write(" " * padding)
        for text, color in segments:
            target.write(colorize(text, color, target))
        target.write("\n")
    target.flush()


def _style_message(text: str, color: str, stream: Any) -> str:
    if not _supports_ansi(stream):
        return text
    base_color = _COLORS[color]

    def style_line(line: str) -> str:
        ending = ""
        content = line
        if content.endswith("\r\n"):
            content, ending = content[:-2], "\r\n"
        elif content.endswith(("\r", "\n")):
            content, ending = content[:-1], content[-1:]

        def style_verdict(match: re.Match[str]) -> str:
            verdict_color = _COLORS[_VERDICT_COLORS[match.group(0).upper()]]
            return f"{_RESET}{verdict_color}{match.group(0)}{_RESET}{base_color}"

        if not content:
            return ending
        return f"{base_color}{_VERDICT_PATTERN.sub(style_verdict, content)}{_RESET}{ending}"

    return "".join(style_line(line) for line in text.splitlines(keepends=True))


class ConsoleFormatter(logging.Formatter):
    """Keep styling limited to the configured terminal stream."""

    def __init__(self, stream: Any):
        super().__init__("%(asctime)s %(levelname)s %(message)s")
        self.stream = stream

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        timestamp = self.formatTime(record, self.datefmt)
        prefix = f"{timestamp} {record.levelname}"
        message = rendered[len(prefix):].lstrip() if rendered.startswith(prefix) else rendered
        if record.levelno >= logging.ERROR:
            color, tag = "red", "[!]"
        elif record.levelno >= logging.WARNING:
            color, tag = "yellow", "[-]"
        elif record.levelname == "SUCCESS":
            color, tag = "green", "[+]"
        else:
            color, tag = "cyan", "[*]"
        if _supports_ansi(self.stream):
            heading = f"{_COLORS[color]}{timestamp} {record.levelname} {tag}{_RESET}"
        else:
            heading = f"{timestamp} {record.levelname} {tag}"
        return f"{heading} {_style_message(message, color, self.stream)}"
