
from sqlalchemy import Column, Integer, String, Text, ForeignKey

from sqlalchemy.orm import relationship

from backend.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)

    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)

    title = Column(String(255), nullable=False)

    severity = Column(String(50), nullable=False)

    description = Column(Text)

    file_path = Column(String(500))

    line_number = Column(Integer)

    scanner = Column(String(100))

    scan = relationship("Scan", back_populates="findings")
