"""AliasZero client: sign and send mail to the AliasZero relay from Python."""

from .client import (
    AliasZeroAuthError,
    AliasZeroBadRequest,
    AliasZeroClient,
    AliasZeroError,
    AliasZeroRejected,
    AliasZeroTemporaryError,
    AliasZeroValidationError,
)
from .contact import LIMITS, Contact, clean_line, start_address, subject_start
from .message import BuiltMessage, build_contact_message
from .signature import sign, verify_signature

__all__ = [
    "start_address",
    "subject_start",
    "AliasZeroAuthError",
    "AliasZeroBadRequest",
    "AliasZeroClient",
    "AliasZeroError",
    "AliasZeroRejected",
    "AliasZeroTemporaryError",
    "AliasZeroValidationError",
    "BuiltMessage",
    "Contact",
    "LIMITS",
    "build_contact_message",
    "clean_line",
    "sign",
    "verify_signature",
]
__version__ = "2.2.0"
