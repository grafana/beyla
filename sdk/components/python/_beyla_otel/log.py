"""Logging for the Beyla Python injector."""

import os
import sys


PREFIX = "[Beyla OpenTelemetry Injector Python]"

_LOG_LEVELS = {
    "debug": 10,
    "info": 20,
    "warn": 30,
    "warning": 30,
    "error": 40,
    "none": 100,
    "off": 100,
}
_DEFAULT_LOG_LEVEL = _LOG_LEVELS["info"]


def _current_log_level():
    raw = os.environ.get("OTEL_INJECTOR_LOG_LEVEL")
    if not raw:
        return _DEFAULT_LOG_LEVEL
    return _LOG_LEVELS.get(raw.strip().lower(), _DEFAULT_LOG_LEVEL)


def _should_log(level):
    return _LOG_LEVELS[level] >= _current_log_level()


def debug(message):
    """Write diagnostic details when injector debug logging is enabled."""
    if _should_log("debug"):
        print("{} {}".format(PREFIX, message), file=sys.stderr)


def info(message):
    """Write an informational injector message."""
    if _should_log("info"):
        print("{} {}".format(PREFIX, message), file=sys.stderr)


def warning(message):
    """Write a non-fatal injector warning."""
    if _should_log("warning"):
        print("{} {}".format(PREFIX, message), file=sys.stderr)


def error(message):
    """Write an injector error message."""
    if _should_log("error"):
        print("{} {}".format(PREFIX, message), file=sys.stderr)
