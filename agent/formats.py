"""Compatibility import for callers of the former audit format detector."""

from firmware_analysis.formats import identify_binary

__all__ = ["identify_binary"]
