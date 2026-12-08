"""FileGuard – File Integrity Monitor.

A beginner-friendly cybersecurity application that monitors authorized
directories and detects file changes using SHA-256 cryptographic hashes.
"""

from fileguard.config import APP_NAME, APP_SUBTITLE, APP_VERSION

__all__ = ["APP_NAME", "APP_SUBTITLE", "APP_VERSION"]
__version__ = APP_VERSION
