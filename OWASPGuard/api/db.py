"""
Database models for OWASPGuard.
SQLite for dev / PostgreSQL for production.
Includes: User, Repository, Scan, Finding (with lifecycle), VulnerabilityEvent, ScanFinding.
"""
import os
import enum
from datetime import datetime, timezone
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean,
    DateTime, Text, JSON, ForeignKey, Enum as SAEnum, Table
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
_DB_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{_DB_DIR}/owaspguard.db")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {},
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------
class UserRole(str, enum.Enum):
    ADMIN     = "ADMIN"
    DEVELOPER = "DEVELOPER"
    VIEWER    = "VIEWER"


class VulnStatus(str, enum.Enum):
    OPEN    = "OPEN"
    FIXED   = "FIXED"
    IGNORED = "IGNORED"


class EventType(str, enum.Enum):
    DETECTED     = "DETECTED"
    REDETECTED   = "REDETECTED"
    IGNORED      = "IGNORED"
    AUTO_IGNORED = "AUTO_IGNORED"
    FIXED        = "FIXED"


# ---------------------------------------------------------------------------
# Association table
# ---------------------------------------------------------------------------
scan_findings = Table(
    "scan_findings", Base.metadata,
    Column("scan_id",    Integer, ForeignKey("scans.id",    ondelete="CASCADE"), primary_key=True),
    Column("finding_id", Integer, ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"
    id            = Column(Integer, primary_key=True, index=True)
    username      = Column(String, unique=True, nullable=False)
    email         = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role          = Column(SAEnum(UserRole), default=UserRole.DEVELOPER)
    created_at    = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    events        = relationship("VulnerabilityEvent", back_populates="user")


class Repository(Base):
    __tablename__ = "repositories"
    id         = Column(Integer, primary_key=True, index=True)
    name       = Column(String, unique=True, nullable=False)
    url        = Column(String, nullable=False)
    platform   = Column(String, default="github")
    active     = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_scan  = Column(DateTime, nullable=True)
    scans      = relationship("Scan", back_populates="repository", cascade="all, delete")


class Scan(Base):
    __tablename__ = "scans"
    id           = Column(Integer, primary_key=True, index=True)
    repo_id      = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True)
    scan_source  = Column(String, nullable=True)      # "github" | "local"
    scan_path    = Column(String, nullable=True)       # URL or path
    status       = Column(String, default="done")
    started_at   = Column(DateTime, nullable=True)
    finished_at  = Column(DateTime, nullable=True)
    total_vulns  = Column(Integer, default=0)
    scan_meta    = Column(JSON, default=dict)
    repository   = relationship("Repository", back_populates="scans")
    findings     = relationship("Finding", secondary=scan_findings, back_populates="scans")


class Finding(Base):
    __tablename__ = "findings"
    id                = Column(Integer, primary_key=True, index=True)
    repo_id           = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True)

    # Location
    file_path         = Column(String, nullable=False)
    line_number       = Column(Integer, default=0)
    code_snippet      = Column(Text, nullable=True)
    context_window    = Column(Text, nullable=True)

    # Classification
    vuln_type         = Column(String, nullable=False)
    description       = Column(Text, nullable=True)
    owasp_category    = Column(String, nullable=True)
    cwe_id            = Column(String, nullable=True)
    cve_id            = Column(String, nullable=True)
    severity          = Column(String, default="MEDIUM")
    severity_score    = Column(Float, nullable=True)

    # Lifecycle
    status            = Column(SAEnum(VulnStatus), default=VulnStatus.OPEN)
    first_detected    = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen         = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Detection
    scan_type         = Column(String, nullable=True)
    rule_id           = Column(String, nullable=True)
    ml_confidence     = Column(Float, nullable=True)
    ai_verdict        = Column(String, nullable=True)
    ai_confidence     = Column(Float, nullable=True)
    ai_reasoning      = Column(Text, nullable=True)

    # Remediation
    remediation       = Column(Text, nullable=True)
    exploit_example   = Column(Text, nullable=True)
    secure_fix        = Column(Text, nullable=True)

    # SCA fields
    package           = Column(String, nullable=True)
    version           = Column(String, nullable=True)

    created_at        = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    scans             = relationship("Scan", secondary=scan_findings, back_populates="findings")
    events            = relationship("VulnerabilityEvent", back_populates="finding", cascade="all, delete")


class VulnerabilityEvent(Base):
    __tablename__ = "vulnerability_events"
    id           = Column(Integer, primary_key=True, index=True)
    finding_id   = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    event_type   = Column(SAEnum(EventType), nullable=False)
    user_id      = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    timestamp    = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    notes        = Column(Text, nullable=True)
    finding      = relationship("Finding", back_populates="events")
    user         = relationship("User", back_populates="events")
