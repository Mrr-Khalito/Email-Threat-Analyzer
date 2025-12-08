# app/main.py
from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Dict
from app.analyzer import analyze_email
import traceback

app = FastAPI(
    title="Email Threat Analyzer API",
    description="Analyzes emails for phishing and suspicious content",
    version="1.0.0",
)

# CORS setup
origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "*",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EmailRequest(BaseModel):
    email_text: str


@app.get("/")
async def root():
    return {"message": "Email Threat Analyzer API is running"}


@app.post("/analyze")
async def analyze(request: EmailRequest) -> Dict:
    email_text = request.email_text.strip()
    if not email_text:
        raise HTTPException(status_code=400, detail="Email content cannot be empty")

    try:
        result = analyze_email(email_text)
        return result
    except Exception as e:
        print("=== ANALYSIS ERROR ===")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")


@app.post("/analyze-file")
async def analyze_file(file: UploadFile = File(...)) -> Dict:
    if not file.filename.lower().endswith((".txt", ".eml")):
        raise HTTPException(
            status_code=400, detail="Only .txt or .eml files are allowed"
        )

    try:
        content_bytes = await file.read()
        if len(content_bytes) > 1_048_576:  # 1 MB limit
            raise HTTPException(status_code=400, detail="File too large (max 1MB)")
        email_text = content_bytes.decode("utf-8", errors="ignore")
        result = analyze_email(email_text)
        return result
    except Exception as e:
        print("=== FILE ANALYSIS ERROR ===")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"File analysis failed: {str(e)}")
