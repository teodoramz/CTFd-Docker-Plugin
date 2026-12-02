"""
Compatibility import: the compose parser lives in utils/compose.py (pure
module, unit-tested without CTFd).
"""
from ..utils.compose import (  # noqa: F401
    ComposeValidationError, compose_endpoints, get_entry_service, parse_compose,
)
