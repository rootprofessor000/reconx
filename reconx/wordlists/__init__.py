"""Bundled wordlists for subdomain enumeration and directory brute forcing."""

import importlib.resources as _resources
from pathlib import Path as _Path


def _get_wordlist_dir() -> _Path:
    """Return the absolute path to the wordlists directory."""
    return _Path(__file__).resolve().parent


SUBDOMAINS_TOP500: _Path = _get_wordlist_dir() / "subdomains-top500.txt"
DIRECTORIES_COMMON: _Path = _get_wordlist_dir() / "directories-common.txt"
