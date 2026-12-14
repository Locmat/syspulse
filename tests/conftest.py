"""Shared pytest fixtures supporting real PostgreSQL 16 (CI/Docker) and SQLite fallback."""

import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, get_settings
from app.db import Base, get_db
from app.main import app


@pytest.fixture(scope="session")
def db_engine():
    test_url = os.getenv("TEST_DATABASE_URL")
    if test_url:
        engine = create_engine(test_url, pool_pre_ping=True)
    else:
        engine = create_engine(
            "sqlite:///./test_syspulse.db",
            connect_args={"check_same_thread": False},
        )
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if not test_url and os.path.exists("./test_syspulse.db"):
        os.remove("./test_syspulse.db")


@pytest.fixture
def db_session(db_engine) -> Generator[Session, None, None]:
    TestingSession = sessionmaker(
        bind=db_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    session = TestingSession()
    # Clean tables in reverse FK dependency order before each test.
    for table in reversed(Base.metadata.sorted_tables):
        session.execute(table.delete())
    session.commit()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client(
    db_engine,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    monkeypatch.setattr("app.main.engine", db_engine)

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    def override_settings() -> Settings:
        return Settings(api_key="test-secret-key", webhook_url=None)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = override_settings
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
