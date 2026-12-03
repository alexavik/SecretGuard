"""Database schema migration helpers."""

from sqlalchemy import Engine

from secretguard.database.models import Base


def run_migrations(engine: Engine) -> None:
    """Ensure all schema tables exist cleanly."""
    Base.metadata.create_all(bind=engine)
