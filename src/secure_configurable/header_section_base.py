"""Base class of the ConfigSections that each configure one security header."""

from abc import abstractmethod

from application_settings import ConfigSectionBase, dataclass
from secure.headers import BaseHeader


@dataclass(frozen=True)
class HeaderConfigSectionBase(ConfigSectionBase):
    """Base class of the ConfigSections that configure one security header."""

    enabled: bool = True
    """Whether or not to set this header; False leaves it out, also when the preset contains it. Default: True."""

    def as_secure_header(self) -> BaseHeader | None:
        """Return the secure header object that this section describes, or None if the header is not enabled."""
        return self._build_header() if self.enabled else None

    @abstractmethod
    def _build_header(self) -> BaseHeader:
        """Return the secure header object that this section describes; only called if enabled."""
