"""Abstract base class for file scanning provider APIs."""

from abc import ABC, abstractmethod
from typing import Dict, Any, Union
from flask import Response


class FileScanProvider(ABC):
    """Base class for file scanning provider implementations.

    Subclasses should implement query_file, upload_file, get_vendor_name,
    configure, and optionally get_reports methods to integrate with different
    scanning providers.
    """

    @abstractmethod
    def configure(self, config: 'configparser.ConfigParser') -> None:
        """Configure scanner from config file.

        The implementation should read from the appropriate section name
        defined by the scanner class and store all configuration internally
        in self.config.

        Args:
            config: ConfigParser instance with loaded config file

        Raises:
            configparser.NoSectionError: If required section is missing
            configparser.NoOptionError: If required config option is missing
            ValueError: If configuration is invalid
        """
        pass  # pylint: disable=unnecessary-pass

    @abstractmethod
    def get_vendor_name(self) -> str:
        """Return the vendor name for this scanning provider.

        Returns:
            Vendor name string (e.g., 'Checkpoint', 'VirusTotal')
        """
        pass  # pylint: disable=unnecessary-pass

    @abstractmethod
    def get_supported_file_types(self) -> list[str]:
        """Return list of supported MIME types.

        Returns:
            List of supported MIME type strings
        """
        pass  # pylint: disable=unnecessary-pass

    @abstractmethod
    def get_analysis_duration(self) -> int:
        """Return expected analysis duration in seconds.

        Returns:
            Analysis duration in seconds
        """
        pass  # pylint: disable=unnecessary-pass

    @abstractmethod
    def query_file(self, hash_type: str,
                   filehash: str) -> Union[Response, Dict[str, Any]]:
        """Query scan results for a file by hash.

        Args:
            hash_type: Hash algorithm type (e.g., 'sha256', 'sha1')
            filehash: File hash string

        Returns:
            Flask Response or json dict with scan results
        """
        pass  # pylint: disable=unnecessary-pass

    @abstractmethod
    def upload_file(self, hash_type: str, filehash: str,
                    filename: str,
                    file_data: bytes) -> Union[Response, Dict[str, Any]]:
        """Upload a file for scanning.

        Args:
            hash_type: Hash algorithm type (e.g., 'sha256', 'sha1')
            filehash: File hash string
            filename: Original filename
            file_data: Raw file bytes

        Returns:
            Flask Response or json dict with upload status
        """
        pass  # pylint: disable=unnecessary-pass

    def get_reports(self, hash_type: str,
                    filehash: str) -> Union[Response, Dict[str, Any]]:
        """Get detailed scan reports (optional, not all providers support this).

        Args:
            hash_type: Hash algorithm type (e.g., 'sha256', 'sha1')
            filehash: File hash string

        Returns:
            Flask Response or json dict with report data or error
        """
        raise NotImplementedError("This provider does not support reports")


# Scanner registry for config-based provider selection
_SCANNER_REGISTRY: Dict[str, type] = {}


def register_scanner(name: str):
    """Decorator to register scanner providers by name.

    Args:
        name: Configuration section name for this scanner provider

    Example:
        @register_scanner("checkpoint")
        class CheckpointThreatProtection(FileScanProvider):
            ...
    """
    def decorator(cls):
        _SCANNER_REGISTRY[name.lower()] = cls
        return cls
    return decorator


def get_scanner_class(name: str) -> type:
    """Get scanner class by configuration name.

    Args:
        name: Scanner provider name from config file

    Returns:
        Scanner class implementing FileScanProvider

    Raises:
        ValueError: If scanner name is not registered
    """
    scanner_cls = _SCANNER_REGISTRY.get(name.lower())
    if not scanner_cls:
        available = ", ".join(_SCANNER_REGISTRY.keys())
        raise ValueError(
            f"Unknown scanner provider: {name}. Available: {available}"
        )
    return scanner_cls
