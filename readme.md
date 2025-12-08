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

🧠 AI Model:DistilBERT:
i)Detects phishing intent from text
ii)Classifies email content as benign or malicious
iii)Extracts semantic meaning (not just keywords)


AI/NLP:
i)DistilBERT for phishing detection
ii)Keyword-based heuristics
iii)URL analysis & domain intelligence

✅ Recommended Approach: 
i)Weighted
ii)Contextual Keyword Scoring + Phrase 
iii)Pattern Detection

✅ Suggestions for Improvement:
i)Include domain/brand context:Your analyzer could detect company‑portal.example vs hr-payroll@company‑portal.example and match with known brands to flag more confidently.
ii)Tweak social score weighting:DHL shows 30 (medium) for social; you might want a stricter threshold for emails that invoke urgent action even if technical risk = 0.
iii)Consider common phishing templates:Your test emails contain invoice, account verification, delivery update—these should trigger slightly higher social risk weighting.
iv)Optional: link domain check:Even if the URL is example.com, for future real datasets, check if the domain matches the sender’s expected domain.

✅
| Improvement                              | Files to Update                           |
| ---------------------------------------- | ----------------------------------------- |
| Brand/Domain Context Matching            | `nlp_rules.py`, `utils.py`                |
| Weighted Social Engineering Score Tweaks | `nlp_rules.py`, `phishing_keywords.txt`   |
| Template Pattern Detection               | `nlp_rules.py`, `phishing_keywords.txt`   |
| Link Domain Consistency Check            | `utils.py`, `analyzer.py`, `nlp_rules.py` |

