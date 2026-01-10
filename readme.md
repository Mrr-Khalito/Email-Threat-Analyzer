AI-Powered Email Threat Analyzer.
================================
phishing-analyzer/
├── frontend/
│   └── src/
│       ├── App.tsx                    # Main application component
│       ├── main.tsx                   # App entry point (Vite + React)
│       ├── components/
│       │   ├── EmailInput.tsx         # Email text input + analyze button
│       │   ├── ScoreDisplay.tsx       # Risk score + explanation
│       │   ├── Recommendations.tsx    # Safety guidance based on analysis
│       │   ├── SuspiciousLinks.tsx    # Extracted URLs preview
│       │   └── ThemeToggle.tsx        # Optional light/dark mode switch
│       └── styles/
│           └── globals.css            # Tailwind + custom UI styling
│
├── backend/
│   ├── app/
│   │   ├── main.py                    # FastAPI routes and API entrypoint
│   │   ├── analyzer.py                # Combines rule-based checks + AI output
│   │   ├── scoring.py                 # Merges signals → produces final risk %
│   │   ├── distilbert_model.py        # Loads DistilBERT + runs phishing inference
│   │   ├── nlp_rules.py               # Keyword and suspicious-pattern detectors
│   │   ├── utils.py                   # Email parsing, URL extraction, headers
│   │   └── __init__.py                # Makes 'app' a Python module
│   ├── requirements.txt               # FastAPI, transformers, torch, etc.
│   └── data/
│       ├── phishing_keywords.txt      # High-risk words/phrases
│       ├── domain_blacklist.txt       # Suspicious or known-bad domains
│       └── sample_emails.txt          # Optional demo/testing data
│
├── README.md
└── .gitignore

🧠 AI Model:DistilBERT:Distilbert-base-uncased
i)Detects phishing intent from text
ii)Classifies email content as benign or malicious
iii)Extracts semantic meaning (not just keywords)


AI/NLP:
i)DistilBERT for phishing detection
ii)Keyword-based heuristics
iii)URL analysis & domain intelligence
