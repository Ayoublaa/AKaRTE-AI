"""Accès à la base SQLite locale."""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, g

JEUX = [
    ("Démonstration synthétique", "synthetique"),
    ("Laboratoire, jeu 1", "laboratoire"),
    ("Laboratoire, jeu 2", "laboratoire"),
    ("Laboratoire complet (carte)", "laboratoire"),
]


def maintenant():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["BASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def fermer(_erreur=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def initialiser():
    db = get_db()
    db.executescript((Path(__file__).parent / "schema.sql").read_text(encoding="utf-8"))
    for table in ("affirmations", "reference"):  # base créée avant la v0.3
        if "priorite" not in [c["name"] for c in db.execute(f"PRAGMA table_info({table})")]:
            db.execute(f"ALTER TABLE {table} ADD COLUMN priorite TEXT")
    db.executemany("INSERT OR IGNORE INTO jeux (nom, origine) VALUES (?, ?)", JEUX)
    db.commit()
