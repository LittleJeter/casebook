from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.main as main_mod
from app.database import Base, get_db
from app.service import bootstrap_cases


@pytest.fixture()
def db_session(monkeypatch: pytest.MonkeyPatch) -> Generator[Session]:
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    TestingSessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, future=True)
    Base.metadata.create_all(bind=test_engine)

    monkeypatch.setattr(main_mod, "bootstrap", lambda: None)

    with TestingSessionLocal() as session:
        bootstrap_cases(session)
        yield session


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient]:
    def _override_get_db() -> Generator[Session]:
        yield db_session

    main_mod.app.dependency_overrides[get_db] = _override_get_db
    with TestClient(main_mod.app) as c:
        yield c
    main_mod.app.dependency_overrides.clear()
