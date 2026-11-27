"""Repository facade for scan history."""
from .database import save_scan, list_scans

__all__ = ["save_scan", "list_scans"]
