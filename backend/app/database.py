from collections.abc import Generator

from sqlalchemy import Boolean, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    slug: Mapped[str] = mapped_column(String(80), primary_key=True)
    case_number: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(220))
    summary: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(24))  # critical | high | medium | low
    status: Mapped[str] = mapped_column(String(32), default="open")  # open | investigating | contained | closed
    disposition: Mapped[str] = mapped_column(
        String(48), default="undetermined"
    )  # undetermined | true_positive_contained | true_positive_escalated | benign_true_positive | false_positive_tuned
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    host_name: Mapped[str] = mapped_column(String(120))
    host_ip: Mapped[str] = mapped_column(String(64))
    affected_user: Mapped[str] = mapped_column(String(140))
    raw_eml: Mapped[str] = mapped_column(Text, default="")
    edr_events_json: Mapped[str] = mapped_column(Text, default="[]")
    opened_at: Mapped[str] = mapped_column(String(48))
    first_triaged_at: Mapped[str | None] = mapped_column(String(48), nullable=True)
    closed_at: Mapped[str | None] = mapped_column(String(48), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)


class EvidenceLockerItem(Base):
    __tablename__ = "evidence_locker_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_slug: Mapped[str] = mapped_column(String(80), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    artifact_type: Mapped[str] = mapped_column(String(48))
    label: Mapped[str] = mapped_column(String(220))
    content_excerpt: Mapped[str] = mapped_column(Text)
    sha256_digest: Mapped[str] = mapped_column(String(64))
    prev_chain_hash: Mapped[str] = mapped_column(String(64))
    chain_hash: Mapped[str] = mapped_column(String(64))
    pinned_by: Mapped[str] = mapped_column(String(120))
    pinned_at: Mapped[str] = mapped_column(String(48))
    note: Mapped[str] = mapped_column(Text, default="")


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_slug: Mapped[str] = mapped_column(String(80), index=True)
    action_type: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(260))
    vendor_cli: Mapped[str] = mapped_column(Text)
    executed_by: Mapped[str] = mapped_column(String(120))
    executed_at: Mapped[str] = mapped_column(String(48))


class TuningRule(Base):
    __tablename__ = "tuning_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    scope_field: Mapped[str] = mapped_column(String(48))
    scope_value: Mapped[str] = mapped_column(String(260))
    justification: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[str] = mapped_column(String(48))
    expires_at: Mapped[str] = mapped_column(String(48))


class RuleToggle(Base):
    __tablename__ = "rule_toggles"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
