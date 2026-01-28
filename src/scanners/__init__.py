"""Scanner provider implementations.

This package contains all scanner provider implementations. Importing this
package automatically registers all available scanners with the registry.
"""

# Import all scanner implementations to trigger registration
from . import threat_protection

__all__ = ['threat_protection']
