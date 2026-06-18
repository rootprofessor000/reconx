"""ReconX — Modular Recon Automation Framework.

A comprehensive, modular reconnaissance automation framework designed for
penetration testing and bug bounty workflows. ReconX chains together
subdomain enumeration, port scanning, technology fingerprinting, header
analysis, directory brute-forcing, JavaScript analysis, subdomain takeover
detection, and screenshotting into a single automated pipeline.
"""

__version__ = "1.0.0"
__author__ = "ReconX Contributors"
__description__ = "Modular Recon Automation Framework for Penetration Testing & Bug Bounty"

from reconx.core.config import ScanConfig, get_default_config, load_config
from reconx.core.models import ScanReport, Target

__all__ = [
    "__version__",
    "__author__",
    "__description__",
    "ScanConfig",
    "ScanReport",
    "Target",
    "get_default_config",
    "load_config",
]
