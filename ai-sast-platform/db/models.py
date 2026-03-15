"""
Database models for the AI-Driven SAST Platform.
Uses SQLAlchemy with SQLite (dev) / PostgreSQL (prod).
"""
import os
from datetime import datetime, timezone
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean,
    DateTime, Text, JSON, ForeignKey, Enum as SAEnum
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


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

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
    scan_meta    = Column(JSON, default=dict)                  # scanner stats, timing

    repository   = relationship("Repository", back_populates="scans")
    findings     = relationship("Finding", back_populates="scan", cascade="all, delete")


class Finding(Base):
    """A single deduplicated, ML-scored, council-reviewed vulnerability."""
    __tablename__ = "findings"

    id                = Column(Integer, primary_key=True, index=True)
    scan_id           = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"))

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
    scan              = relationship("Scan", back_populates="findings")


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
