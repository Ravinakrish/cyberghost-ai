from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from phishing_scanner import analyze_phishing_url
from profile_scanner import compare_profiles
from sms_scanner import analyze_sms_message

app = FastAPI(
    title="CyberGhost AI Backend",
    description="Backend API for the CyberGhost AI Threat Intelligence Platform",
    version="0.1.0",
)

# Allow requests from local dev/preview and deployed Vercel frontend
ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:4174",
    "http://127.0.0.1:4174",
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


class PhishingAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class UrlCheckSignal(BaseModel):
    label: str
    status: Literal["pass", "warn", "fail"]
    detail: str


class PhishingAnalyzeResponse(BaseModel):
    id: str
    url: str
    score: int
    verdict: Literal["Safe", "Suspicious", "High Risk"]
    risk: Literal["safe", "low", "medium", "high", "critical"]
    scannedAt: str
    domainAgeDays: int | None = None
    registrar: str
    redirects: int | None = None
    hasSsl: bool
    sslIssuer: str | None = None
    sslValidUntil: str | None = None
    dnsResolved: bool
    signals: list[UrlCheckSignal]


@app.post("/api/phishing/analyze", response_model=PhishingAnalyzeResponse)
def analyze_phishing(payload: PhishingAnalyzeRequest):
    """Run real lexical, DNS, SSL, and SSRF-safe HTTP redirect checks on a URL."""
    try:
        return analyze_phishing_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to complete phishing analysis right now.",
        ) from exc


class SmsAnalyzeRequest(BaseModel):
    sender: str = Field(default="", max_length=100)
    message: str = Field(..., min_length=1, max_length=2000)


class SmsAnalyzeResponse(BaseModel):
    id: str
    sender: str
    message: str
    verdict: Literal["Safe", "Spam", "Phishing"]
    risk: Literal["safe", "low", "medium", "high", "critical"]
    confidence: int
    category: Literal[
        "Financial Scam",
        "Delivery Fraud",
        "Prize / Crypto Lure",
        "Impersonation",
        "Legitimate",
    ]
    triggers: list[str]
    advice: str
    scannedAt: str


@app.post("/api/sms/analyze", response_model=SmsAnalyzeResponse)
def analyze_sms(payload: SmsAnalyzeRequest):
    """Run offline rule-based scam detection on an SMS sender and message."""
    try:
        return analyze_sms_message(payload.sender, payload.message)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to complete SMS analysis right now.",
        ) from exc


class ProfileSnapshotInput(BaseModel):
    platform: str = Field(default="", max_length=60)
    handle: str = Field(..., min_length=1, max_length=100)
    displayName: str = Field(..., min_length=1, max_length=120)
    bio: str = Field(default="", max_length=1000)
    followers: int = Field(..., ge=0)
    following: int = Field(..., ge=0)
    accountAgeDays: int = Field(..., ge=0)


class ProfileCompareRequest(BaseModel):
    official: ProfileSnapshotInput
    suspect: ProfileSnapshotInput
    avatarSimilarity: int | None = Field(default=None, ge=0, le=100)


class ProfileCompareResponse(BaseModel):
    overallScore: int
    risk: Literal["safe", "low", "medium", "high", "critical"]
    verdict: Literal[
        "Likely Authentic",
        "Needs Review",
        "High Impersonation Risk",
    ]
    handleSimilarity: int
    nameSimilarity: int
    bioSimilarity: int
    avatarSimilarity: int | None = None
    behaviorRisk: int
    platformMismatch: bool
    notes: list[str]


@app.post("/api/profile/analyze", response_model=ProfileCompareResponse)
def analyze_profile(payload: ProfileCompareRequest):
    """Compare an official reference profile against a suspect profile offline."""
    try:
        return compare_profiles(
            payload.official.model_dump(),
            payload.suspect.model_dump(),
            payload.avatarSimilarity,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to complete profile similarity analysis right now.",
        ) from exc
