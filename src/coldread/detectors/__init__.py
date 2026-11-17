from __future__ import annotations

"""Detector package.

Importing this package registers every built-in rule with the registry. Adding
a rule now means one line here, not an edit in the scan loop as well. Detector
execution order comes from the @register(order=...) value, so import order is
not behaviour.
"""
from . import (binary, encoding, hidden, hierarchy, secrets, semantic,
               toolconfig, unicode, volume)

__all__ = ["binary", "encoding", "hidden", "hierarchy", "secrets", "semantic",
           "toolconfig", "unicode", "volume"]
