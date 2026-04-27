# MailGuardAI

MailGuardAI is a full-stack phishing email analysis system.
It combines rule-based security checks with DistilBERT inference to classify email risk and return explainable signals.

## Features
- Analyze raw email text for phishing risk.
- Composite risk scoring (`Safe`, `Low`, `Medium`, `High`, `Critical`).
- URL intelligence (domain heuristics + live checks with timeout safeguards).
- Header spoofing and domain mismatch detection.
- Attachment and QR (quishing) signal analysis.
- Actionable recommendations in the response.
- Web dashboard with analysis history and JSON export.

## Tech Stack
- Frontend: React, TypeScript, Vite, Tailwind CSS
- Backend: FastAPI, Uvicorn, Pydantic
- AI/NLP: Transformers, PyTorch, DistilBERT

## Project Structure
```text
Email-Threat-Analyzer/
├── backend/
│   ├── app/
│   ├── data/
│   └── distliBERT/
├── ui/
```

## Quick Start

### 1) Backend
```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 2) Frontend
```bash
cd ui
npm install
npm run dev
```

Open: `http://localhost:5173`

## API (Core)
- `GET /health` - service and model status
- `GET /ready` - readiness check
- `POST /analyze` - analyze email text
- `POST /analyze-file` - analyze `.txt`/`.eml` upload

### Analyze Example
```bash
curl -X POST http://localhost:8000/analyze \
	-H "Content-Type: application/json" \
	-d '{"email_text":"From: test@example.com\nSubject: Verify account\n\nClick here to verify your account."}'
```

## Configuration
Useful environment variables include:
- `VITE_API_BASE_URL`
- `MAX_EMAIL_TEXT_CHARS`
- `MAX_UPLOAD_BYTES`
- `PHISHING_THRESHOLD`
- `DISTILBERT_MODEL_PATH`
- `DISTILBERT_HF_TOKEN`

## Notes
- Model and training assets are in `backend/distliBERT/`.
- Rule/heuristic data is in `backend/data/`.
- UI screenshots and logo are in `MailGuardAi-Images/`.

## License
No license file is currently included in this repository.
