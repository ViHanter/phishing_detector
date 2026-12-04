"""Shared pytest configuration.

Tests must never write to the tracked SQLite databases (``kb/phishing.db`` and
``storage/scans.sqlite3``).  The FastAPI startup hook initialises both databases,
so every test run would otherwise dirty the working tree.  An autouse fixture
redirects both module-level paths into a per-test temporary directory; tests are
free to override them again with ``monkeypatch``.
"""
import pytest


@pytest.fixture(autouse=True)
def isolate_databases(tmp_path, monkeypatch):
    from kb import db as kb_db
    from storage import database as storage_db

    monkeypatch.setattr(kb_db, "DB_PATH", tmp_path / "kb.sqlite3")
    monkeypatch.setattr(storage_db, "DB_PATH", tmp_path / "scans.sqlite3")
