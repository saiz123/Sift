"""sift — transparent, self-hosted alert triage."""

__version__ = "1.10.0"

from .server import main
from .routes import Handler

__all__ = ["main", "Handler", "__version__"]
