"""
apexis.backend.core.database
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
SQLite database setup using SQLAlchemy (async).
Stores all flagged alerts for querying via the API.

Why SQLite?
───────────
Lightweight, zero-config, file-based. Perfect for a
portfolio project. In production this would be PostgreSQL.
The async setup (aiosqlite) means DB queries don't block
the FastAPI event loop.
"""

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, mapped_column, Mapped
from sqlalchemy import Integer, Float, String, Text, DateTime
from datetime import datetime
from pathlib import Path


DB_PATH = Path("data/apexis.db")
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

DATABASE_URL = f"sqlite+aiosqlite:///{DB_PATH}"

engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class AlertModel(Base):
    """ORM model for the alerts table."""
    __tablename__ = "alerts"

    id            : Mapped[int]   = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id    : Mapped[str]   = mapped_column(String(64),  index=True)
    timestamp     : Mapped[str]   = mapped_column(String(32),  index=True)
    ip_address    : Mapped[str]   = mapped_column(String(45),  index=True)
    user_id       : Mapped[str]   = mapped_column(String(64),  index=True)
    endpoint      : Mapped[str]   = mapped_column(String(256))
    method        : Mapped[str]   = mapped_column(String(10))
    status_code   : Mapped[int]   = mapped_column(Integer)
    threat_score  : Mapped[float] = mapped_column(Float,       index=True)
    threat_level  : Mapped[str]   = mapped_column(String(16),  index=True)
    if_score      : Mapped[float] = mapped_column(Float)
    ae_score      : Mapped[float] = mapped_column(Float)
    country_code  : Mapped[str]   = mapped_column(String(4))
    user_agent    : Mapped[str]   = mapped_column(String(512))
    # context passed to the Oracle (nullable: older rows do not have them)
    latency_ms          : Mapped[float] = mapped_column(Float, nullable=True)
    payload_size_b      : Mapped[float] = mapped_column(Float, nullable=True)
    requests_in_session : Mapped[int]   = mapped_column(Integer, nullable=True)
    is_new_ip_for_user          : Mapped[float] = mapped_column(Float, nullable=True)
    is_home_ip_deviation        : Mapped[float] = mapped_column(Float, nullable=True)
    is_foreign_country_for_user : Mapped[float] = mapped_column(Float, nullable=True)
    ip_300s_req_count   : Mapped[float] = mapped_column(Float, nullable=True)
    ip_300s_401_rate    : Mapped[float] = mapped_column(Float, nullable=True)
    ip_300s_404_rate    : Mapped[float] = mapped_column(Float, nullable=True)
    ip_300s_429_rate    : Mapped[float] = mapped_column(Float, nullable=True)
    llm_report    : Mapped[str]   = mapped_column(Text,  nullable=True)
    created_at    : Mapped[str]   = mapped_column(String(32), default=lambda: datetime.utcnow().isoformat())


async def init_db():
    """Create all tables if they don't exist."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db():
    """FastAPI dependency — yields an async DB session."""
    async with AsyncSessionLocal() as session:
        yield session