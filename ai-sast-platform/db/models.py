"""
Database models for the AI-Driven SAST Platform.
Uses SQLAlchemy with SQLite (dev) / PostgreSQL (prod).
"""
import os
from datetime import datetime, timezone
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean,
    DateTime, Text, JSON, ForeignKey, Enum as SAEnum, Table
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
import enum

# ---------------------------------------------------------------------------
# Engine setup
# ---------------------------------------------------------------------------
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sast_platform.db")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {},
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """FastAPI dependency for DB sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables."""
    Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------
class ScanStatus(str, enum.Enum):
    PENDING   = "pending"
    RUNNING   = "running"
    DONE      = "done"
    FAILED    = "failed"


class Verdict(str, enum.Enum):
    TRUE_POSITIVE  = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN      = "UNCERTAIN"


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class UserRole(str, enum.Enum):
    ADMIN     = "ADMIN"
    DEVELOPER = "DEVELOPER"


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
# Association table: links findings ↔ scans (many-to-many)
# ---------------------------------------------------------------------------
scan_findings = Table(
    "scan_findings",
    Base.metadata,
    Column("scan_id",    Integer, ForeignKey("scans.id",    ondelete="CASCADE"), primary_key=True),
    Column("finding_id", Integer, ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class User(Base):
    """Platform user with role-based access."""
    __tablename__ = "users"

    id            = Column(Integer, primary_key=True, index=True)
    username      = Column(String, unique=True, nullable=False)
    email         = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role          = Column(SAEnum(UserRole), default=UserRole.DEVELOPER)
    created_at    = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    events = relationship("VulnerabilityEvent", back_populates="user")


class Repository(Base):
    """A registered GitHub or GitLab repository."""
    __tablename__ = "repositories"

    id         = Column(Integer, primary_key=True, index=True)
    name       = Column(String, unique=True, nullable=False)   # "owner/repo"
    url        = Column(String, nullable=False)
    platform   = Column(String, default="github")              # "github" | "gitlab"
    token_env  = Column(String, nullable=True)                 # env var holding PAT
    active     = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_scan  = Column(DateTime, nullable=True)

    scans      = relationship("Scan", back_populates="repository", cascade="all, delete")


class Scan(Base):
    """A single scan run on a repository."""
    __tablename__ = "scans"

    id           = Column(Integer, primary_key=True, index=True)
    repo_id      = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"))
    commit_sha   = Column(String, nullable=True)
    trigger      = Column(String, default="scheduled")         # "scheduled"|"webhook"|"manual"
    status       = Column(SAEnum(ScanStatus), default=ScanStatus.PENDING)
    started_at   = Column(DateTime, nullable=True)
    finished_at  = Column(DateTime, nullable=True)
    total_vulnerabilities = Column(Integer, default=0)
    scan_meta    = Column(JSON, default=dict)                  # scanner stats, timing

    repository   = relationship("Repository", back_populates="scans")
    findings     = relationship("Finding", secondary=scan_findings, back_populates="scans")


class Finding(Base):
    """A single deduplicated, ML-scored, council-reviewed vulnerability."""
    __tablename__ = "findings"

    id                = Column(Integer, primary_key=True, index=True)
    repo_id           = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True)

    # Location
    file_path         = Column(String, nullable=False)
    line_number       = Column(Integer, default=0)
    col               = Column(Integer, default=0)
    code_snippet      = Column(Text, nullable=True)
    context_window    = Column(Text, nullable=True)            # ±5 lines

    # Classification
    vuln_type         = Column(String, nullable=False)
    owasp_category    = Column(String, nullable=True)
    cwe_id            = Column(String, nullable=True)
    severity          = Column(SAEnum(Severity), default=Severity.MEDIUM)

    # Lifecycle tracking
    status            = Column(SAEnum(VulnStatus), default=VulnStatus.OPEN)
    first_detected    = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen         = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Detection
    detected_by       = Column(JSON, default=list)             # ["semgrep","bandit"]
    ml_confidence     = Column(Float, nullable=True)
    ml_model          = Column(String, nullable=True)          # "lightgbm"|"codebert"

    # AI Council
    verdict           = Column(SAEnum(Verdict), nullable=True)
    council_confidence= Column(Float, nullable=True)
    fp_argument       = Column(Text, nullable=True)
    tp_argument       = Column(Text, nullable=True)
    fp_rebuttal       = Column(Text, nullable=True)
    tp_rebuttal       = Column(Text, nullable=True)
    judge_reasoning   = Column(Text, nullable=True)
    include_in_report = Column(Boolean, default=True)

    # Remediation
    description       = Column(Text, nullable=True)
    exploit_example   = Column(Text, nullable=True)
    secure_fix        = Column(Text, nullable=True)

    created_at        = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    scans             = relationship("Scan", secondary=scan_findings, back_populates="findings")
    events            = relationship("VulnerabilityEvent", back_populates="finding", cascade="all, delete")


class VulnerabilityEvent(Base):
    """Audit log entry recording a vulnerability lifecycle event."""
    __tablename__ = "vulnerability_events"

    id               = Column(Integer, primary_key=True, index=True)
    finding_id       = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    event_type       = Column(SAEnum(EventType), nullable=False)
    user_id          = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    timestamp        = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    notes            = Column(Text, nullable=True)

    finding = relationship("Finding", back_populates="events")
    user    = relationship("User", back_populates="events")


class ThreatIntelEntry(Base):
    """Cached CVE / CWE entries from NVD, MITRE, OSV."""
    __tablename__ = "threat_intel"

    id               = Column(Integer, primary_key=True, index=True)
    source           = Column(String, nullable=False)          # "nvd"|"osv"|"mitre"
    entry_id         = Column(String, unique=True, nullable=False)  # "CVE-2024-XXXX"
    cwe_ids          = Column(JSON, default=list)
    description      = Column(Text, nullable=True)
    severity         = Column(String, nullable=True)
    cvss_score       = Column(Float, nullable=True)
    affected_packages= Column(JSON, default=list)
    fetched_at       = Column(DateTime, default=lambda: datetime.now(timezone.utc))
