"""Wainemu: emulate a 64-bit Windows program inside containment and report what it tried to do.

The engine is Speakeasy (pinned in pyproject.toml). This package owns containment, the machine
profile, budgets, the output format and the list of limitations; the engine is replaceable behind it.
"""
__version__ = "0.4.0"
SCHEMA = "wainemu/1"
