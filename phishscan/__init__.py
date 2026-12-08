"""phishscan: explainable phishing URL analysis (lexical, domain, SSL and reputation checks)."""

from .analyzer import Finding, Report, analyze

__version__ = "2.0.0"
__all__ = ["Finding", "Report", "analyze", "__version__"]
