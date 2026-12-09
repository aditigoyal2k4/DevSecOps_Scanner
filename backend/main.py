
from fastapi import FastAPI

from backend.routes.auth import router as auth_router
from backend.routes.scans import router as scans_router

app = FastAPI(
    title="DevSecOps Vulnerability Scanner",
    description="Automated Security Scanner with GenAI Fix Advisor",
    version="1.0.0"
)

app.include_router(auth_router)
app.include_router(scans_router)

@app.get("/")
def home():
    return {
        "message": "Welcome to DevSecOps Security Scanner!",
        "status": "Running"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
