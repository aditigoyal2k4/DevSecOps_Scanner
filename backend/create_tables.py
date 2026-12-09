
from backend.database import Base, engine

from backend.models.user import User
from backend.models.scan import Scan
from backend.models.finding import Finding

Base.metadata.create_all(bind=engine)

print("All database tables created successfully!")
