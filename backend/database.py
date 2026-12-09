
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

from backend.config import settings

# Connect Python to PostgreSQL
engine = create_engine(
    settings.DATABASE_URL,
    echo=True
)

# Create database sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Base class for database models
Base = declarative_base()


# Provide a database session when needed
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
