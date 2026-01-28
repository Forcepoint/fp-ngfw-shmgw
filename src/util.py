"""Utility functions for debugging and logging."""

import json
from functools import wraps

from flask import current_app, Response

def dump_json(out):
    """Print JSON output if debugging is enabled in config."""
    if hasattr(current_app, 'scanner') and current_app.scanner.config.get("dump"):
        print(json.dumps(out, indent=4))


def debug(func):
    """Decorator to dump JSON responses for debugging purposes."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        resp = func(*args, **kwargs)
        if isinstance(resp, Response):
            dump_json(resp.json)
        else:
            dump_json(resp)
        return resp
    return wrapper
