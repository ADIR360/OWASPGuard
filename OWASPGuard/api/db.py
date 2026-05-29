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
_is_sqlite = "sqlite" in DATABASE_URL

engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False,
        "timeout": 30,          # wait up to 30s before raising "database is locked"
    } if _is_sqlite else {},
    pool_pre_ping=True,
)

# Enable WAL mode — allows concurrent reads alongside a single writer,
# dramatically reducing "database is locked" errors in multi-threaded servers.
if _is_sqlite:
    from sqlalchemy import event as _sa_event

    @_sa_event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")  # safe + faster with WAL
        cur.execute("PRAGMA busy_timeout=30000")  # 30s in ms (belt-and-suspenders)
        cur.execute("PRAGMA cache_size=-65536")   # 64 MB page cache
        cur.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create tables if they don't exist, then add any missing columns."""
    Base.metadata.create_all(bind=engine)
    _migrate_missing_columns()


def _migrate_missing_columns():
    """Auto-add columns that exist in ORM models but not in the SQLite DB.

    SQLAlchemy's create_all never alters existing tables, so new columns
    added to models after the DB was first created will be missing.
    This function inspects and issues ALTER TABLE ADD COLUMN as needed.
    """
    import sqlalchemy as sa

    inspector = sa.inspect(engine)
    existing_tables = inspector.get_table_names()

    for table_name, table_obj in Base.metadata.tables.items():
        if table_name not in existing_tables:
            continue  # table will be created by create_all

        existing_cols = {c["name"] for c in inspector.get_columns(table_name)}

        for col in table_obj.columns:
            if col.name in existing_cols:
                continue

            # Derive the SQL type string
            col_type = col.type.compile(engine.dialect)

            # Build default clause
            default_clause = ""
            if col.default is not None:
                val = col.default.arg
                if callable(val):
                    pass  # skip callable defaults (handled by ORM)
                elif isinstance(val, str):
                    default_clause = f" DEFAULT '{val}'"
                elif isinstance(val, bool):
                    default_clause = f" DEFAULT {1 if val else 0}"
                elif isinstance(val, (int, float)):
                    default_clause = f" DEFAULT {val}"

            sql = f"ALTER TABLE {table_name} ADD COLUMN {col.name} {col_type}{default_clause}"
            try:
                with engine.begin() as conn:
                    conn.execute(sa.text(sql))
                print(f"[DB Migration] Added column {table_name}.{col.name} ({col_type})")
            except Exception as exc:
                # Column might already exist in a race, or other edge case
                if "duplicate column" not in str(exc).lower():
                    print(f"[DB Migration] Warning: could not add {table_name}.{col.name}: {exc}")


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


class IgnoreCategory(str, enum.Enum):
    IGNORE_HERE       = "IGNORE_HERE"        # This specific instance only
    IGNORE_COMPLETELY = "IGNORE_COMPLETELY"   # Prevent future detections (same vuln_type + file)
    FALSE_POSITIVE    = "FALSE_POSITIVE"      # Confirmed false positive


# ---------------------------------------------------------------------------
# Association tables
# ---------------------------------------------------------------------------
scan_findings = Table(
    "scan_findings", Base.metadata,
    Column("scan_id",    Integer, ForeignKey("scans.id",    ondelete="CASCADE"), primary_key=True),
    Column("finding_id", Integer, ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)

# Project-level access control: which users have access to which repos
user_repo_access = Table(
    "user_repo_access", Base.metadata,
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("repo_id", Integer, ForeignKey("repositories.id", ondelete="CASCADE"), primary_key=True),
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
    assigned_repos = relationship("Repository", secondary=user_repo_access, back_populates="assigned_users")


class Repository(Base):
    __tablename__ = "repositories"
    id                  = Column(Integer, primary_key=True, index=True)
    name                = Column(String, unique=True, nullable=False)
    url                 = Column(String, nullable=False)
    platform            = Column(String, default="github")
    active              = Column(Boolean, default=True)
    created_at          = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_scan           = Column(DateTime, nullable=True)
    github_token        = Column(String, nullable=True)       # PAT for private repos
    webhook_secret      = Column(String, nullable=True)       # webhook signature secret
    scan_interval       = Column(Integer, default=28800)      # seconds between auto-scans (8 hours)
    last_scanned_commit = Column(String, nullable=True)       # HEAD SHA at last scan
    scans               = relationship("Scan", back_populates="repository", cascade="all, delete")
    assigned_users      = relationship("User", secondary=user_repo_access, back_populates="assigned_repos")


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
    cvss_score        = Column(Float, nullable=True)   # CVSS v3.1 base score (0.0–10.0)
    exposure_tier     = Column(String, nullable=True)  # INTERNET | INTERNAL | CLI | UNKNOWN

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
    ai_evidence       = Column(JSON, nullable=True)    # list[str] — ensemble evidence bullets
    ai_cot_answers    = Column(JSON, nullable=True)    # LLM chain-of-thought sub-answers dict
    gnn_score         = Column(Float, nullable=True)   # GNN TP probability 0-1 (higher = more likely real vuln)
    verification_status = Column(String, default="UNVERIFIED", nullable=True)  # AI_VERIFIED | HEURISTIC | UNVERIFIED

    # Remediation
    remediation       = Column(Text, nullable=True)
    exploit_example   = Column(Text, nullable=True)
    secure_fix        = Column(Text, nullable=True)

    # Exploitability engine
    exploit_analysis  = Column(JSON, nullable=True)      # full exploit analysis result
    exploit_confirmed = Column(Boolean, nullable=True)   # True if exploit was confirmed

    # SCA fields
    package           = Column(String, nullable=True)
    version           = Column(String, nullable=True)

    # Ignore audit trail
    ignore_category   = Column(SAEnum(IgnoreCategory), nullable=True)
    ignore_reason     = Column(Text, nullable=True)
    ignored_by        = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ignored_at        = Column(DateTime, nullable=True)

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


# ---------------------------------------------------------------------------
# False Positive Feedback Loop Models
# ---------------------------------------------------------------------------
class FPFeedback(Base):
    """One record per user-confirmed false positive — the raw training signal."""
    __tablename__ = "fp_feedback"
    id             = Column(Integer, primary_key=True, index=True)
    finding_id     = Column(Integer, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    user_id        = Column(Integer, ForeignKey("users.id",    ondelete="SET NULL"), nullable=True)
    rule_id        = Column(String, nullable=False, index=True)
    file_extension = Column(String, nullable=True)       # ".jsx", ".py", ".js"
    ast_node_type  = Column(String, nullable=True)       # "Constant", "JsxAttribute", "Call"
    token_pattern  = Column(Text, nullable=True)         # normalized structural token seq
    fingerprint    = Column(String, index=True)          # SHA256 of key fields
    dismiss_reason = Column(Text, nullable=True)
    code_context   = Column(Text, nullable=True)         # surrounding 5 lines (raw)
    ast_context    = Column(JSON, nullable=True)         # structured AST context for GNN
    created_at     = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class FPPattern(Base):
    """Aggregated false-positive pattern — one row per unique fingerprint."""
    __tablename__ = "fp_patterns"
    fingerprint         = Column(String, primary_key=True)
    rule_id             = Column(String, index=True)
    file_extension      = Column(String, nullable=True)
    ast_node_type       = Column(String, nullable=True)
    token_pattern       = Column(Text, nullable=True)
    example_code        = Column(Text, nullable=True)    # representative code snippet
    dismiss_count       = Column(Integer, default=1)
    repo_count          = Column(Integer, default=1)     # distinct repos where seen
    confidence_decay    = Column(Float, default=0.0)     # subtracted from rule confidence
    auto_suppressed     = Column(Boolean, default=False)
    suppressed_at       = Column(DateTime, nullable=True)
    whitelist_candidate = Column(Boolean, default=False)
    whitelist_approved  = Column(Boolean, default=False)
    whitelist_approved_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    whitelist_approved_at = Column(DateTime, nullable=True)
    first_seen          = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen           = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class FPRetrainRun(Base):
    """Audit log of every GNN retraining run."""
    __tablename__ = "fp_retrain_runs"
    id              = Column(Integer, primary_key=True, index=True)
    triggered_at    = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    training_size   = Column(Integer, nullable=True)    # number of FP labels used
    f1_before       = Column(Float, nullable=True)
    f1_after        = Column(Float, nullable=True)
    model_swapped   = Column(Boolean, default=False)    # True if new model was promoted
    duration_s      = Column(Float, nullable=True)
    notes           = Column(Text, nullable=True)


# ---------------------------------------------------------------------------
# Scan Queue — FIFO scheduler with commit-hash dedup + retry
# ---------------------------------------------------------------------------
class ScanQueueStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    DONE    = "DONE"
    FAILED  = "FAILED"
    SKIPPED = "SKIPPED"   # same-commit: no new code


class ScanQueueEntry(Base):
    """One entry per scheduled scan attempt."""
    __tablename__ = "scan_queue"
    id               = Column(Integer, primary_key=True, index=True)
    repo_id          = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True)
    status           = Column(SAEnum(ScanQueueStatus), default=ScanQueueStatus.PENDING, index=True)
    priority         = Column(Integer, default=0)           # 0=normal, 1=urgent
    enqueued_at      = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    started_at       = Column(DateTime, nullable=True)
    finished_at      = Column(DateTime, nullable=True)
    next_retry_at    = Column(DateTime, nullable=True)      # backoff: don't pick up before this
    retry_count      = Column(Integer, default=0)
    max_retries      = Column(Integer, default=3)
    last_error       = Column(Text, nullable=True)
    commit_hash      = Column(String, nullable=True)        # HEAD SHA scanned
    scan_duration_s  = Column(Float, nullable=True)         # wall-clock seconds
    scan_id          = Column(Integer, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    triggered_by     = Column(String, default="scheduler")  # "scheduler" | "user"
    repository       = relationship("Repository", foreign_keys=[repo_id])


# ---------------------------------------------------------------------------
# GNN Label — per-finding TP/FP ground truth for retraining feedback loop
# ---------------------------------------------------------------------------
class GNNLabel(Base):
    """Records a confirmed verdict for one finding.

    Populated by:
      • Human confirmation / dismissal in the UI  (source="human")
      • AI ensemble high-confidence verdict        (source="ai_ensemble")
      • Auto-triage suppression                    (source="auto_triage")

    The GNN trainer reads this table to build its training dataset, so every
    human or AI confirmation directly improves future GNN accuracy.
    """
    __tablename__ = "gnn_labels"

    id           = Column(Integer, primary_key=True, index=True)
    finding_id   = Column(
        Integer,
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    label        = Column(Integer, nullable=False)          # 1 = TRUE_POSITIVE, 0 = FALSE_POSITIVE
    source       = Column(String(32), default="human")      # "human" | "ai_ensemble" | "auto_triage"
    confidence   = Column(Float, nullable=True)             # verdict confidence 0.0-1.0
    recorded_at  = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    notes        = Column(Text, nullable=True)              # optional audit note

    finding      = relationship("Finding", foreign_keys=[finding_id])
