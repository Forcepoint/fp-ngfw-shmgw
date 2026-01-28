"""SHM Gateway Flask application entry point."""

import sys
import signal
from flask import Flask

from config import get_config, ConfigurationError
from shm import shm_api

app = Flask(__name__)
app.register_blueprint(shm_api)

# Initialize scanner singleton with configuration
try:
    app.scanner = get_config()
except ConfigurationError as e:
    print(f"Configuration error: {e}")
    sys.exit(1)

def terminate(signum, frame):
    """Signal handler for graceful termination."""
    sys.exit(0)

signal.signal(signal.SIGTERM, terminate)
