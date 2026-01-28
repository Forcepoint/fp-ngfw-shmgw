"""Configuration management for SHM gateway."""

import configparser
import scanners  # Import to register all scanner providers  # pylint: disable=unused-import
from file_scan_provider import get_scanner_class


class ConfigurationError(Exception):
    """Raised when configuration is invalid or missing."""


def _read_config():
    """Read configuration from ./config file."""
    config = configparser.ConfigParser()
    config.read("../config")
    return config


def get_config():
    """Load and validate application configuration.

    Returns:
        Scanner instance with configuration loaded

    Raises:
        ConfigurationError: If required configuration is missing or invalid
    """
    config = _read_config()

    # Detect scanner provider from config section names
    sections = [s for s in config.sections() if s != 'DEFAULT']
    if not sections:
        raise ConfigurationError("No scanner configuration section found in config file")

    scanner_section = sections[0]

    try:
        scanner_cls = get_scanner_class(scanner_section)
        scanner = scanner_cls()
        scanner.configure(config)

        return scanner
    except ValueError as e:
        raise ConfigurationError(f"Scanner configuration error: {e}") from e

