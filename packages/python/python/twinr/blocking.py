"""A session whose requests block until the response is read, for scripts and notebooks."""

from twinr._twinr import BlockingSession as Session

__all__ = ["Session"]
