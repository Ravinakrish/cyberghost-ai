from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="CyberGhost AI Backend",
    description="Backend API for the CyberGhost AI Threat Intelligence Platform",
    version="0.1.0",
)

# Allow requests from local dev/preview and deployed Vercel frontend
ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "https://cyberghost-ai.vercel.app",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    """Verify that the CyberGhost AI backend server is up and reachable."""
    return {
        "status": "success",
        "message": "CyberGhost AI Backend is running",
    }
