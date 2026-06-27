"""Application configuration helpers."""

from __future__ import annotations

import argparse
import os


def psk_from_text(text: str | None) -> bytes:
    value = text if text is not None else os.environ.get("SECURECHANNEL_PSK", "change-me-strong-psk")
    if len(value.encode("utf-8")) < 8:
        raise ValueError("PSK should be at least 8 bytes for this demo")
    return value.encode("utf-8")


def add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4320)
    parser.add_argument("--psk", default=None, help="pre-shared key text; or use SECURECHANNEL_PSK")
