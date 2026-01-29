# shmgw - Developer info

The shmgw is implemented in python using [Flask][flask-link]. When run in the provided
containers, [nginx][nginx-link] is used as the web server and [gunicorn][gunicorn-link]
takes care of the wsgi part.

A Makefile with some useful targets is provided to ease development. The targets will
take care of creating a Python virtual environment (venv) with the required dependencies.

To run a development version of the server use

    make run-dev-server

This will start the API gateway on `localhost:5000`. DEV_HOST and DEV_PORT environment
variables can be used to specify an IP-address and port the server listens on. The
The Threat Prevention API configuration and CA certificate are read from the
repo root directory, when using the development server.

To run the unit tests and pylint linter for the project you can use:

    make pylint
    make tests

A unit test coverage less than 90% or a pylint score of less than 9.5 will fail
the run.

To remove the generated python virtual environment run:

    make clean

## Implementing New Scanners

To add support for a new file scanning provider, create a class that inherits
from `FileScanProvider` and implements the required abstract methods.

### Scanner Registration

New scanner providers must be registered with a configuration name using the
`@register_scanner` decorator. The name should match the section name in the
configuration file.

```python
from file_scan_provider import FileScanProvider, register_scanner

@register_scanner("myscannerName")
class MyScanner(FileScanProvider):
    """My custom scanner implementation."""
    ...
```

### Required Methods

Your scanner class must implement these methods:

1. **`configure(self, config: configparser.ConfigParser) -> None`** - Read and validate configuration
   - Args: `config` (ConfigParser instance with loaded config file)
   - Returns: None (stores configuration internally in `self.config`)
   - This method should read from its config section and handle defaults
   - Should raise `ValueError` if configuration is invalid

2. **`get_vendor_name(self) -> str`** - Return the vendor name
   - Returns: Vendor name string (e.g., 'Checkpoint', 'VirusTotal')

3. **`query_file(self, hash_type: str, filehash: str) -> Union[Response, Dict[str, Any]]`** - Query scan results for a file by hash
   - Args: `hash_type` (e.g., 'sha256'), `filehash` (hash string)
   - Returns: Flask Response or dict with scan results

4. **`upload_file(self, hash_type: str, filehash: str, filename: str, file_data: bytes) -> Union[Response, Dict[str, Any]]`** - Upload a file for scanning
   - Args: `hash_type`, `filehash`, `filename`, `file_data` (raw bytes)
   - Returns: Flask Response or dict with upload status

### Optional Methods

5. **`get_reports(self, hash_type: str, filehash: str) -> Union[Response, Dict[str, Any]]`** - Get detailed scan reports (if supported by provider)
   - Default implementation raises `NotImplementedError`
   - Override if your provider supports detailed reports

### Configuration File

Create a section in the `config` file matching your registered scanner name:

```ini
[MyScannerName]
host = scanner.example.com
api_key = your_key_here
# ... other scanner-specific options
```

The gateway automatically detects the scanner provider from the first section
name in the config file and instantiates the corresponding registered class.

### Example Implementation

```python
from file_scan_provider import FileScanProvider, register_scanner
import configparser
import shm_response as shm

@register_scanner("myscanner")
class MyScanner(FileScanProvider):
    """My custom scanner implementation."""

    def __init__(self):
        self.config = {}

    def configure(self, config: configparser.ConfigParser) -> None:
        """Configure scanner from config file."""
        section = "MyScanner"

        try:
            self.config["host"] = config.get(section, "host")
            self.config["api_key"] = config.get(section, "api_key")
            # ... read other config options
        except configparser.NoOptionError as e:
            raise ValueError(f"Missing required config: {e}")

    def get_vendor_name(self):
        return "MyScanner"

    def query_file(self, hash_type, filehash):
        # Make API call to provider
        # Parse response
        # Return shm.benign(), shm.malicious(), shm.pending(), etc.
        pass

    def upload_file(self, hash_type, filehash, filename, file_data):
        # Upload file to provider
        # Parse response
        # Return shm.file_uploaded(), shm.invalid_request(), etc.
        pass
```

Save your scanner implementation in `src/scanners/myscanner.py`, then add it to
`src/scanners/__init__.py`:

```python
from . import threat_prevention
from . import myscanner  # Add your scanner module

__all__ = ['threat_prevention', 'myscanner']
```

See `scanners/threat_prevention.py` for a complete reference implementation.

See `threat_prevention.py` for a complete reference implementation.

[flask-link]: https://flask.palletsprojects.com/en/stable/
[gunicorn-link]: https://gunicorn.org/
[nginx-link]: https://nginx.org/

