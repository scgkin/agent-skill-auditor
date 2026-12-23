"""agent-skill-auditor: local, explainable audit for AI agent skills."""
__version__="0.1.0"
from .scanner import scan_path, scan_text, Finding
__all__=["scan_path","scan_text","Finding","__version__"]
