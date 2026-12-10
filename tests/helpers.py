"""Helpers for the tests."""

from secure import Secure
from secure.headers import BaseHeader


def emitted(header: BaseHeader | None) -> str:
    """The 'Name: value' line that secure would set for this header."""
    assert header is not None
    secure = Secure()
    secure.headers_list.append(header)
    return str(secure)
