from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

DATABASE_URL = "sqlite:///./safespace_v2.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    salt = Column(String, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    title = Column(String, nullable=False)
    perpetrator_handle = Column(String, nullable=False)
    platform = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow)

    evidence_items = relationship(
        "EvidenceItem", back_populates="incident", cascade="all, delete-orphan"
    )


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    evidence_type = Column(String, nullable=False)  # message | screenshot | url
    content_or_filename = Column(Text, nullable=False)
    file_path = Column(String, nullable=True)
    sha256_hash = Column(String(64), nullable=False)
    ai_category = Column(String, nullable=False)
    ai_risk_level = Column(String, nullable=False)
    ai_explanation = Column(Text, nullable=False)
    captured_at = Column(DateTime, default=utcnow)

    incident = relationship("Incident", back_populates="evidence_items")


def init_db():
    Base.metadata.create_all(bind=engine)
