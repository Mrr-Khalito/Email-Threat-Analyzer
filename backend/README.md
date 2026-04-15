# Email Threat Analyzer Backend

**MailGuardAI** — A hybrid **rule-based + ML-driven** email phishing and threat detection system. Analyzes emails for suspicious URLs, social engineering signals, malicious attachments, and credential harvesting tactics using advanced scoring algorithms and transformer-based AI.

---

## 📋 Table of Contents

1. [System Overview](#-system-overview)
2. [Architecture](#-architecture)
3. [Module Breakdown](#-module-breakdown)
4. [Dataset Breakdown](#-dataset-breakdown)
5. [Data Flow](#-data-flow)
6. [AI/ML Components](#-aiml-components)
7. [API Overview](#-api-overview)
8. [Current Limitations & Issues](#-current-limitations--issues)
9. [Improvement Opportunities](#-improvement-opportunities)

---

## 🧠 System Overview

**MailGuardAI** is a comprehensive email threat detection system that combines:

- **Rule-based Detection**: Pattern matching, keyword analysis, heuristic signals
- **NLP Analysis**: Linguistic profiling, social engineering indicators, urgency detection
- **Technical Analysis**: URL analysis, domain reputation, header validation, IP detection
- **ML-based Classification**: DistilBERT transformer model for phishing prediction
- **Attachment Analysis**: File type risk assessment, macro detection, QR code scanning
- **Multi-factor Scoring**: Composite risk scoring across 5 categories (Technical, Linguistic, Domain, Social, Attachment)

### Key Features:

✅ **URL Analysis** - Domain blacklist checking, suspicious TLD detection, IP address detection, URL shortener detection, homograph attack detection  
✅ **NLP-Based Detection** - Keyword profiling, social engineering phrase detection, urgency indicators, credential lure patterns  
✅ **Rule-Based Scoring** - Pattern-based threat signals with weighted scoring  
✅ **ML Integration** - Hugging Face DistilBERT model for phishing probability estimation  
✅ **Attachment Risk Assessment** - High-risk file type detection, macro-enabled document detection, QR code extraction and analysis  
✅ **Header Validation** - SPF/DKIM/DMARC checking, header spoofing detection, authentication validation  
✅ **Async API** - FastAPI-based REST endpoints with concurrent URL analysis

---

## 🏗 Architecture

The system follows a **layered, sequential pipeline architecture**:

```
Email Input (main.py)
    ↓
[Email Parser] (analyzer.py)
    ├─→ Extract Headers
    ├─→ Extract Body (Plain Text + HTML)
    ├─→ Extract attachments + QR codes
    └─→ Extract URLs
    ↓
[Parallel Processing]
    ├─→ URL Analysis (url_analysis.py)
    │   ├─ Domain reputation check (domain_reputation.json + url_heuristics.json)
    │   ├─ Suspicious TLD detection
    │   ├─ IP address resolution
    │   └─ Live URL analysis (landing page parsing)
    │
    ├─→ NLP Analysis (nlp_rules.py)
    │   ├─ Keyword profiling (keyword_profiles.json)
    │   ├─ Social engineering detection
    │   └─ Linguistic pattern matching
    │
    ├─→ Header Validation (utils.py)
    │   ├─ Sender authentication
    │   ├─ SPF/DKIM/DMARC validation
    │   └─ Reply-to mismatch detection
    │
    └─→ Attachment Analysis (scoring.py)
        ├─ File type risk assessment (analysis_profile.json)
        ├─ Macro detection
        ├─ QR code extraction and phishing analysis
        └─ File size anomalies
    ↓
[Composite Scoring] (scoring.py)
    ├─ Technical Score (links, IP, shorteners)
    ├─ Linguistic Score (NLP results)
    ├─ Social Score (urgency, authority signals)
    ├─ Domain Score (sender consistency)
    └─ Attachment Score (file risk)
    ↓
[AI Prediction] (distilbert_model.py)
    └─ DistilBERT phishing probability (0-1)
    ↓
[Final Fusion Score] (scoring.py)
    ├─ Weighted composite of rule + AI scores
    └─ Risk classification (Safe/Low/Medium/High/Critical)
    ↓
API Response (main.py)
    └─ Return analysis results to client
```

### Key Architectural Patterns:

- **Async Processing**: FastAPI with async/await for concurrent operations
- **Rule + AI Fusion**: Score aggregation from both rule-based and ML predictions
- **Lazy Model Loading**: DistilBERT loads on demand (can be async in background)
- **Caching**: URL analysis results cached via `@lru_cache` for performance
- **Modular Design**: Each analysis component is isolated (though with tight coupling via shared utils)

---

## 📁 Module Breakdown

### **main.py** — API Server & Request Handler

**Purpose**: FastAPI application that exposes REST endpoints for email analysis.

**Responsibilities**:
- Define HTTP endpoints for email submission
- Validate incoming requests and file uploads
- Orchestrate DistilBERT model lifecycle (initialization, loading, shutdown)
- Handle model preloading and background loading
- Return structured JSON responses

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `root()` | None | `{"message": str}` | Health check endpoint |
| `health()` | None | Dict with model status | Returns system health + model ready state |
| `ready()` | None | `{"status": "ready"}` or 503 | Waits for model to be ready |
| `analyze()` | `EmailRequest` (JSON) | Dict with analysis results | Primary analysis endpoint (POST /analyze) |
| `analyze_file()` | File upload (.eml/.txt) | Dict with analysis results | File-based analysis endpoint |
| `analyze_text()` | `EmailRequest` (JSON) | Dict with analysis results | Alias for text submission |
| `model_status()` | None | Dict with model info | Returns DistilBERT model status |
| `_wait_for_model_ready()` | timeout_seconds | None (or 503 on timeout) | Blocks until model is available |

**Configuration** (via environment variables):
- `MAX_UPLOAD_BYTES`: Max file size (default: 1MB)
- `MAX_EMAIL_TEXT_CHARS`: Max email text length (default: 250KB)
- `CORS_ORIGINS`: Allowed origins (default: localhost:5173)
- `MODEL_PRELOAD_ON_STARTUP`: Load model in background (default: true)
- `MODEL_WARMUP`: Run warmup inference (default: false)
- `MODEL_STARTUP_TIMEOUT_SECONDS`: Timeout for startup (default: 15s)

**Dependencies**:
- `analyzer.py` → `analyze_email()` function
- `distilbert_model.py` → Model initialization and management

---

### **analyzer.py** — Email Parser & Orchestrator

**Purpose**: Parses raw email (MIME format) and extracts all components, then orchestrates analysis flow.

**Responsibilities**:
- Parse email headers (From, To, Subject, Date, Reply-To, etc.)
- Extract body text (plain text + HTML)
- Identify and isolate hidden HTML content
- Extract all URLs from text and HTML
- Parse and analyze attachments
- Decode QR codes from image attachments
- Detect brand names and attachment hints
- Call subordinate analysis modules

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `analyze_email()` | Email text (str) | Dict with full analysis | **Main entry point** - orchestrates entire analysis |
| `_parse_message()` | Email bytes/string | `Message` object | Parse email into MIME structure |
| `_extract_body_parts()` | `Message` | Dict with text, HTML, URLs | Extract visible and hidden body content |
| `extract_attachments_from_text()` | Raw email | List of attachment dicts | Parse attachments from email |
| `analyze_email_content()` | `Message`, body dict | Dict with URLs, attachments, QR | Aggregate content analysis |
| `_extract_attachments_from_message()` | `Message` | List of attachment dicts | Walk MIME tree to extract attachments |
| `_decode_qr_with_pyzbar()` | Image bytes | List of decoded strings | Extract QR code payloads via pyzbar |
| `_decode_qr_with_opencv()` | Image bytes | List of decoded strings | Extract QR code payloads via OpenCV |
| `_normalize_candidate_url()` | URL candidate | Normalized URL or None | Clean and validate URLs |
| `_detect_phishing_style_url()` | URL | (tags list, reasons list) | Identify phishing patterns in URL |

**Data Dependencies**:
- **analysis_profile.json** → HIGH_RISK_EXTENSIONS, SUSPICIOUS_FILENAME_KEYWORDS, PHISHING_LURE_TERMS, KNOWN_BRAND_ROOTS
- **url_heuristics.json** → Suspicious TLDs (for embedded checks)

**External Dependencies**:
- `nlp_rules.py` → `extract_links()`, `flag_suspicious_links()`, `has_suspicious_tld()`, `is_blacklisted_domain()`
- `scoring.py` → `compute_ai_prediction()`, `compute_composite_score()`, `TAG_WEIGHTS`, `MAX_SCORE`
- `url_analysis.py` → `analyze_url_live()`, `analyze_urls_concurrent()`, `explain_url_analysis()`
- `utils.py` → URL/domain utilities, header spoofing detection, attachment parsing

---

### **scoring.py** — Multi-Factor Risk Scoring

**Purpose**: Aggregates risk signals from multiple sources into composite threat scores.

**Responsibilities**:
- Compute technical score (URL threats, IP detection, shorteners)
- Compute linguistic score (NLP keyword matches)
- Compute social score (urgency, authority phrases)
- Compute domain score (sender consistency, brand similarity)
- Compute attachment score (file risk, QR codes, macros)
- Fuse rule-based and AI scores into final composite
- Provide evidence-based reasoning for scores

**Scoring Weights** (defined in `keyword_profiles.json`):
```python
COMPOSITE_WEIGHTS = {
    "technical": 0.34,      # Link analysis, IP detection
    "social": 0.29,         # Urgency, social engineering
    "linguistic": 0.10,     # NLP keyword analysis
    "domain": 0.27,         # Sender authentication, brand match
    "attachment": ~0.0,     # Factored separately
}

RULE_WEIGHT = 0.58         # Weight of rule-based score
AI_WEIGHT = 0.42           # Weight of DistilBERT prediction
```

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `compute_technical_score()` | links, flagged_links, sender_brand, domain_mismatches, qr_signals | (score: int, max_link_score: int, flags: dict) | Score URL-based threats |
| `compute_linguistic_score()` | email_text | (score: int, matched_phrases: set) | Score based on NLP analysis |
| `compute_social_score()` | email_text, matched_phrases, links, attachments | score: int | Score social engineering tactics |
| `compute_authority_score()` | email_text | (score: int, details: dict) | Score authority/urgency phrases |
| `analyze_attachment_signals()` | attachments | Dict with scores and details | Assess attachment risk |
| `compute_ai_prediction()` | email_text or external prediction | Dict with label/score/confidence | Get DistilBERT prediction |
| `compute_composite_score()` | All individual scores | Dict with final risk analysis | **Final scoring** - fuses all signals |
| `_compute_domain_penalty()` | domain_mismatches | (penalty: int, reasons: set) | Score domain reputation |

**Data Dependencies**:
- **keyword_profiles.json** → TAG_WEIGHTS, COMPOSITE_WEIGHTS, DOMAIN_REASON_WEIGHTS, EVIDENCE_WEIGHTS, HIGH_RISK_EXTENSIONS, MACRO_ENABLED_EXTS, etc.
- **analysis_profile.json** → PHISHING_LURE_TERMS (via analyzer.py)

**Evidence Categories** (from keyword_profiles.json):
- `EVIDENCE_WEIGHTS`: Relative importance of each threat signal
- `EVIDENCE_SCALES`: Maximum count of evidence before saturation
- `TAG_WEIGHTS`: Weights for domain/brand mismatch reasons

---

### **nlp_rules.py** — NLP-Based Threat Detection

**Purpose**: Analyzes email content for linguistic patterns and social engineering indicators.

**Responsibilities**:
- Extract links from plain text and HTML
- Match suspicious keywords (defined in keyword_profiles.json)
- Detect phishing lure language (login, verify, account, password)
- Identify PII request patterns
- Detect hidden HTML text
- Analyze social engineering signals
- Compute NLP risk score

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `extract_links()` | text | List of URLs | Extract URLs from email body |
| `flag_suspicious_links()` | links, sender_brand | Set of flagged URLs | Identify URLs with phishing indicators |
| `has_suspicious_tld()` | url | bool | Check if domain uses suspicious TLD |
| `is_blacklisted_domain()` | url | bool | Check against domain blacklist (domain_reputation.json) |
| `compute_nlp_score()` | email_text | (score: int, matched: set) | Score based on keyword matches |
| `analyze_social_engineering_signals()` | text, links, attachments | Dict with SE indicators | Detect social engineering tactics |
| `detect_pii_requests()` | email_text | Dict with PII patterns | Identify requests for sensitive data |
| `extract_hidden_html_text()` | html | List of hidden text | Extract text from hidden HTML elements |
| `load_domain_blacklist()` | None | Set of domains | Load domain_reputation.json into cache |

**Data Dependencies**:
- **keyword_profiles.json** → ALL category keywords (urgent, payment, verify, brand, high-risk, etc.)
- **domain_reputation.json** → BLACKLISTED_DOMAINS (for domain checks)
- **url_heuristics.json** → SUSPICIOUS_TLDS, shortener domains

**Keyword Categories**:
```
keyword_urgency       - "immediate action required", "verify now"
keyword_payment       - "payment failed", "billing issue", "card declined"
keyword_verify        - "confirm identity", "verify account"
keyword_brand         - "amazon", "apple", "paypal", "google"
keyword_default       - General security/identity keywords
keyword_high          - "fraud alert", "legal action", "unauthorized"
keyword_attachment    - "open attachment", "download"
contextual_keywords   - "account compromised", "unauthorized login"
```

---

### **url_analysis.py** — URL Safety & Landing Page Analysis

**Purpose**: Performs live and heuristic-based URL analysis to detect malicious destinations.

**Responsibilities**:
- Normalize URLs
- Resolve DNS hostnames to IP addresses
- Categorize IP addresses (public, private, loopback, etc.)
- Fetch and parse landing pages
- Detect credential lure patterns in page content
- Analyze redirect chains
- Extract HTML form information
- Build comprehensive URL threat profiles

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `analyze_url_live()` | url, sender_brand | Dict with full URL analysis | **Main function** - live URL safety check |
| `analyze_urls_concurrent()` | List of URLs, sender_brand, max_workers | Dict with aggregated results | Parallel URL analysis |
| `explain_url_analysis()` | url_analysis_result | str | Human-readable explanation |
| `_resolve_host_ips()` | hostname | List of IP addresses | DNS resolution |
| `_ip_category()` | IP address | str (public/private/etc) | Classify IP type |
| `_analyze_url_live_cached()` | url, sender_brand | Dict with analysis | Cached version for performance |
| `_extract_lure_hits()` | text | List of lure patterns | Extract credential lure patterns |
| `_domain_changed()` | url1, url2 | bool | Check for redirect domain change |

**URL Lure Patterns** (hardcoded):
```
login, sign-in, verify, confirm, update, reset, password, auth, 
security, account, payment, invoice, wallet, otp, mfa, 2fa
```

**Data Dependencies**:
- **url_heuristics.json** → SUSPICIOUS_TLDS, shortener domains
- **domain_reputation.json** → Blacklisted domains (via nlp_rules.py)

**External Dependencies**:
- `utils.py` → Domain parsing, URL normalization, brand detection

---

### **utils.py** — Core Utility Functions

**Purpose**: Provides cross-cutting utility functions for URL/domain handling, email parsing, and threat detection.

**Responsibilities**:
- Load and cache configuration from JSON files
- Normalize domain names and URLs
- Extract domain parts (subdomain, root, TLD)
- Detect brand names and brand similarity
- Parse email headers and MIME structure
- Validate URL percent encoding
- Homograph attack detection
- Extract attachments and QR codes
- IP validation and categorization

**Key Data Structures**:
```python
KNOWN_BLACKLIST          - Legacy blacklist set
BRAND_DICTIONARY        - Known brand keywords
GLOBAL_SAFE_DOMAINS     - Trusted domains
LOOKALIKE_MAP           - Unicode lookalike character mappings
SHORTENER_DOMAINS       - URL shortener domains (bit.ly, tinyurl, etc.)
SUSPICIOUS_TLDS         - High-risk TLDs (.ru, .pw, .xyz, etc.)
TRUSTED_DOMAINS         - Whitelisted domains
KNOWN_BRANDS            - Brand → canonical domain mapping
```

**Key Functions**:

| Function | Input | Output | Purpose |
|----------|-------|--------|---------|
| `normalize_url()` | url | str | Normalize & validate URL |
| `get_domain()` | url/email | str | Extract domain from URL |
| `get_domain_parts()` | domain | dict with subdomain/root/tld | Parse domain structure |
| `is_ip_url()` | url | bool | Check if URL uses IP address |
| `is_shortener()` | url | bool | Check if URL is shortener |
| `has_suspicious_tld()` | url | bool | Check for suspicious TLDs |
| `is_blacklisted_domain()` | url | bool | Check against blacklist |
| `is_domain_whitelisted()` | domain | bool | Check if trusted domain |
| `detect_suspicious_domain()` | url, sender_brand | dict with tags/reasons | Comprehensive domain threat check |
| `analyze_url_features()` | url, brand | dict with URL features | Detailed URL property analysis |
| `check_header_spoof()` | from, reply-to, auth, received | dict with SPF/DKIM/DMARC | Email header validation |
| `compute_brand_similarity_score()` | domain, brand | dict with similarity metrics | Brand matching algorithm |
| `detect_homograph()` | domain, brand | dict with punycode/script info | Homograph attack detection |

---

### **distilbert_model.py** — ML-Based Phishing Detection

**Purpose**: Loads and manages DistilBERT transformer model from Hugging Face for phishing classification.

**Responsibilities**:
- Load DistilBERT model from HF repo (default: `Mrr-Khalito/email-threat-distilbert`)
- Tokenize and normalize email text
- Strip headers, signatures, and quoted text
- Chunk text to fit max token length (512 tokens)
- Run inference on chunks
- Aggregate predictions across chunks
- Handle model lifecycle (loading, caching, cleanup)
- Provide confidence scores and debug info

**Key Class: `DistilBERTModel`**

| Property | Type | Purpose |
|----------|------|---------|
| `available` | bool | Model loaded and ready |
| `device` | torch.device | cuda or cpu |
| `threshold` | float | Phishing probability threshold (default: 0.50) |
| `max_length` | int | Max tokens per input (default: 512) |
| `model` | AutoModelForSequenceClassification | Transformer model |
| `tokenizer` | AutoTokenizer | Tokenizer for preprocessing |

**Key Methods**:

| Method | Input | Output | Purpose |
|--------|-------|--------|---------|
| `load()` | block: bool | self | Load model (sync or async) |
| `ensure_loaded()` | None | bool | Ensure model is ready |
| `predict()` | text, include_debug | dict | **Main prediction** - returns label/score/confidence |
| `status()` | None | dict | Return model status info |
| `_normalize_text()` | text | str | Strip headers, signatures, URLs |
| `_chunk_text()` | text | List[str] | Split text into token chunks |
| `_predict_chunk_probability()` | chunk_text | float | Run inference on single chunk |

**Configuration** (environment variables):
- `DISTILBERT_DEVICE`: Force device (cuda/cpu)
- `DISTILBERT_HF_REPO_ID`: HF model repo (default: Mrr-Khalito/email-threat-distilbert)
- `DISTILBERT_HF_TOKEN`: HF authentication token
- `PHISHING_THRESHOLD`: Classification threshold (default: 0.50)
- `DISTILBERT_MAX_LENGTH`: Max token length (default: 512)
- `DISTILBERT_AUTOLOAD`: Auto-load on `get_distilbert_model()` call

**Data Flow in Model**:
1. Raw text input
2. Normalize: Remove headers, signatures, quoted text, URLs, emails, IPs
3. Chunk: Split into 512-token chunks with 25% stride
4. Tokenize: Convert to token IDs
5. Predict: Run all chunks through model
6. Aggregate: Return max probability across chunks
7. Classify: Apply threshold (default 0.50) to get phishing/legit label

**Output Format**:
```json
{
    "source": "distilbert",
    "label": "phishing" or "legit",
    "score": 0.0-1.0,
    "confidence": 0.0-1.0,
    "raw_probs": {
        "legit": 0.0-1.0,
        "phishing": 0.0-1.0
    },
    "reasons": ["list of explanations"],
    "debug": {
        "chunks": number,
        "chunk_phishing_probs": [list],
        "normalized_text": str,
        ...
    }
}
```

---

## 🗂 Dataset Breakdown

### **analysis_profile.json**

**Purpose**: Static profile of file types, keywords, and known brands for analyzer.py attachment analysis.

**Structure**:
```json
{
    "HIGH_RISK_EXTENSIONS": [
        "exe", "dll", "scr", "bat", "cmd", "vbs", "js", "jse", "ps1",
        "apk", "msi", "reg", "jar", "com", "cpl", "hta", "lnk", "url",
        "docm", "xlsm", "pptm", ...
    ],
    "SUSPICIOUS_FILENAME_KEYWORDS": [
        "password", "invoice", "payment", "tax", "qr", "scan", "urgent",
        "verification", "otp", "mfa", "update", ...
    ],
    "PHISHING_LURE_TERMS": [
        "confirm your identity", "verify account", "unusual activity",
        "suspicious login", ...
    ],
    "KNOWN_BRAND_ROOTS": [
        "amazon", "apple", "google", "microsoft", "paypal", ...
    ]
}
```

**Usage**:
- **analyzer.py:** Extract and validate attachment file types (`HIGH_RISK_EXTENSIONS`)
- **analyzer.py:** Detect suspicious filenames that indicate phishing (`SUSPICIOUS_FILENAME_KEYWORDS`)
- **analyzer.py:** Detect phishing lure patterns in email text (`PHISHING_LURE_TERMS`)
- **analyzer.py:** Identify brand names in URLs for brand-stuffing attacks (`KNOWN_BRAND_ROOTS`)

**Key Metrics**:
- ~44 HIGH_RISK_EXTENSIONS
- ~50 SUSPICIOUS_FILENAME_KEYWORDS
- ~30 PHISHING_LURE_TERMS
- ~20 KNOWN_BRAND_ROOTS

---

### **domain_reputation.json**

**Purpose**: Curated blacklist of known malicious domains used in phishing campaigns.

**Structure**:
```json
{
    "known_blacklist": [
        "00.lightb0x.ru",
        "09o.ap2thsh0pk.ru",
        "0apple00.com",
        "fidelityworkplace*.click",  // Partial pattern
        "authent*.ms",
        ...
    ]
}
```

**Usage**:
- **nlp_rules.py:** Check URLs against blacklist via `is_blacklisted_domain()`
- **scoring.py:** Flag blacklisted domains with max threat score (100 points)
- **url_analysis.py:** Immediately mark blacklisted domains as unsafe

**Key Properties**:
- **Scope**: ~200+ malicious domains (evolving)
- **Pattern Matching**: Some entries use wildcards (fidelityworkplace*.click)
- **Coverage**: Phishing, credential harvesting, malware distribution sites
- **Updates**: Curated from threat intelligence feeds

---

### **keyword_profiles.json**

**Purpose**: Comprehensive keyword dictionary with risk weights for NLP-based threat detection.

**Structure**:
```json
{
    "contextual_keywords": {
        "account compromised": 25,
        "account suspended": 25,
        "final notice": 22,
        ...
    },
    "keyword_urgency": {
        "immediate action required": 19,
        "prevent closure": 19,
        ...
    },
    "keyword_payment": {
        "payment failed": 20,
        "card declined": 18,
        ...
    },
    "keyword_brand": {
        "amazon account": 7,
        "apple id": 7,
        ...
    },
    "keyword_high": {
        "fraud alert": 21,
        "legal action": 20,
        ...
    },
    "keyword_verify": {
        "confirm identity": 18,
        "verify account": 19,
        ...
    },
    "keyword_attachment": {
        "open attachment": 8,
        "download attachment": 12,
        ...
    },
    "keyword_default": {
        "action required": 16,
        "update required": 15,
        ...
    },
    "DOMAIN_REASON_WEIGHTS": {
        "homograph": 15,
        "brand_mismatch": 12,
        ...
    },
    "EVIDENCE_WEIGHTS": {
        "blacklist": 25,
        "ip": 20,
        "short": 12,
        ...
    },
    "TAG_WEIGHTS": {
        "credential_lure": 8,
        "brand_squat": 10,
        ...
    }
}
```

**Usage**:
- **scoring.py:** `compute_linguistic_score()` - Score based on keyword matches
- **scoring.py:** `compute_social_score()` - Identify urgency/authority phrases
- **scoring.py:** `compute_technical_score()` - Weight domain threat signals
- **nlp_rules.py:** `compute_nlp_score()` - Match keywords to email text

**Key Categories**:
| Category | Purpose | Example Keywords |
|----------|---------|-----------------|
| `keyword_urgency` | Detect time pressure | "immediate action", "urgent response" |
| `keyword_payment` | Detect payment/billing fraud | "payment failed", "card declined" |
| `keyword_verify` | Detect verification lures | "confirm identity", "verify account" |
| `keyword_brand` | Detect brand impersonation | "amazon account", "apple id" |
| `keyword_high` | High-risk fraud indicators | "fraud alert", "legal action" |
| `contextual_keywords` | Context-aware lures | "account suspended", "unauthorized login" |

**Scoring Logic**:
- Each keyword has a weight (typically 7-25)
- Matching keywords accumulate scores
- Higher weights = stronger threat signals
- Scores are clamped to 0-100 range

---

### **url_heuristics.json**

**Purpose**: Heuristic lists for URL-level threat detection (TLDs, shorteners, keywords).

**Structure**:
```json
{
    "suspicious_tlds": [
        ".ru", ".pw", ".xyz", ".top", ".club", ".cn", ".tk", ".rest",
        ".work", ".country", ".cf", ".ga", ".gq", ".ml", ".click",
        ".cam", ".kim", ".fit", ".loan", ".download", ".review",
        ".zip", ".mov", ".quest", ".support"
    ],
    "shortener_domains": [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
        "is.gd", "buff.ly", "cutt.ly", "lc.chat", "adf.ly",
        "rebrand.ly", "lnkd.in", ...
    ],
    "suspicious_keywords": [
        "login", "secure", "verify", "validate", "account", "session",
        "auth", "confirm", "update", "unlock", "password", "billing",
        "payment", "invoice", "urgent", "security alert", ...
    ]
}
```

**Usage**:
- **nlp_rules.py:** `has_suspicious_tld()` - Flag URLs with risky TLDs (+28 points)
- **url_analysis.py:** `_root_domain()` - Identify shortener domains (+55 points)
- **url_analysis.py:** Pattern matching for lure keywords in URL path
- **scoring.py:** Technical score escalation for detected signals

**Threat Levels by Category**:
- **Suspicious TLDs**: +28 points (easily registered, abuse-prone)
- **URL Shorteners**: +55 points (hide destination, enable redirection attacks)
- **Keyword Patterns**: +24 points (credential harvesting signals)

---

## 🔄 Data Flow

### **Complete Request-to-Response Flow**

```
CLIENT REQUEST (main.py)
├─ POST /analyze {"email_text": "..."}
└─ OR POST /analyze-file (multipart upload)
    ↓
VALIDATION & FILE HANDLING
├─ Validate size (MAX_UPLOAD_BYTES: 1MB)
├─ Validate content (MAX_EMAIL_TEXT_CHARS: 250KB)
├─ Decode file if necessary
└─ Trim to acceptable length
    ↓
WAIT FOR MODEL (main.py)
└─ Block until DistilBERT is ready (timeout: 30s)
    ↓
MAIN ANALYSIS (analyzer.py: analyze_email)
├─ Parse email headers (From, To, Subject, Date, Reply-To)
│  └─ Store in analysis result
│
├─ Extract body (plain text + HTML)
│  ├─ Parse MIME structure
│  ├─ Extract visible text
│  ├─ Extract hidden HTML (from hidden divs, display:none, etc.)
│  └─ Extract URLs from both visible and hidden content
│
├─ Validate sender domain
│  └─ Extract domain from From header
│
├─ Extract attachments
│  ├─ Parse all MIME parts (max 250 parts)
│  ├─ Extract: filename, content-type, size, payload
│  └─ Store attachment metadata
│
└─ Process QR codes from attachments
    ├─ Attempt decode via pyzbar (optional library)
    ├─ Fallback to OpenCV
    └─ Normalize QR payloads to URLs if applicable
    ↓
PARALLEL ANALYSIS PHASE 1 (async)
├─┬─ URL ANALYSIS (url_analysis.py)
│ ├─ For each extracted URL:
│ │  ├─ Normalize (scheme, domain validation)
│ │  ├─ Check domain_reputation.json blacklist → flags as unsafe if matched
│ │  ├─ Resolve hostname via DNS
│ │  ├─ Categorize IP (public/private/reserved)
│ │  ├─ Detect suspicious TLD from url_heuristics.json → +28 points
│ │  ├─ Detect URL shortener → +55 points
│ │  ├─ Detect homograph/brand attacks
│ │  ├─ (Optional) Live fetch: GET landing page, parse HTML
│ │  │  └─ Extract title, forms, text snippets
│ │  │  └─ Detect credential lure patterns in content
│ │  └─ Return comprehensive URL threat profile
│ └─ Cache results in @lru_cache(maxsize=1024)
│
├─┬─ NLP ANALYSIS (nlp_rules.py)
│ ├─ Tokenize body text
│ ├─ Match against keyword_profiles.json categories:
│ │  ├─ keyword_urgency
│ │  ├─ keyword_payment
│ │  ├─ keyword_verify
│ │  ├─ keyword_brand
│ │  ├─ keyword_high
│ │  └─ contextual_keywords
│ ├─ Count matched keywords with weights
│ ├─ Detect social engineering signals (CEO fraud, credential lures)
│ ├─ Detect PII request patterns
│ ├─ Detect hidden text anomalies
│ └─ Return: (score: 0-100, matched_keywords: set)
│
├─┬─ HEADER VALIDATION (utils.py: check_header_spoof)
│ ├─ Compare From domain → Reply-To domain
│ ├─ Check SPF record for alignment
│ ├─ Check DKIM signature validity
│ ├─ Check DMARC policy compliance
│ ├─ Verify Received header chain
│ └─ Return: (spoofing_indicators, auth_score)
│
└─┬─ ATTACHMENT ANALYSIS (scoring.py)
  ├─ For each attachment:
  │  ├─ Extract file extension
  │  ├─ Check HIGH_RISK_EXTENSIONS (analysis_profile.json) → max 92 points
  │  ├─ Detect double extension → max 95 points
  │  ├─ Detect macro-enabled (.docm, .xlsm) → max 90 points
  │  ├─ Detect archive with suspicious keywords → max 70 points
  │  ├─ Detect QR codes → 60 points (or 85 if phishing-related)
  │  └─ Compute individual file score (0-100)
  └─ Aggregate: avg(file_scores) × 0.55 + max(file_scores) × 0.45
    ↓
SCORING AGGREGATION (scoring.py)
├─ **Technical Score** (0-100)
│  ├─ Source: URL analysis results
│  ├─ Factors:
│  │  ├─ Blacklist hits: +100
│  │  ├─ IP address URLs: +90
│  │  ├─ Shortener URLs: +55
│  │  ├─ Suspicious TLDs: +28
│  │  ├─ Homograph domains: +42
│  │  └─ Plain HTTP: +8
│  └─ Floor escalations for critical signals
│
├─ **Linguistic Score** (0-35)
│  ├─ Source: NLP keyword matches
│  ├─ Scaled from raw NLP score (0-10000)
│  └─ Ceiling: LINGUISTIC_MAX = 35
│
├─ **Social Score** (0-100)
│  ├─ Source: Urgency phrases, authority signals
│  ├─ Factors:
│  │  ├─ Urgency phrase matches
│  │  ├─ Authority/title phrase matches
│  │  ├─ Coercion phrase matches
│  │  └─ CEO fraud pattern matching
│  └─ Escalation for obvious BEC patterns
│
├─ **Domain Score** (0-100)
│  ├─ Source: Sender consistency, header validation, brand matching
│  ├─ Factors:
│  │  ├─ From/Reply-To mismatch
│  │  ├─ Brand similarity scoring
│  │  ├─ Homograph detection
│  │  ├─ Domain reputation
│  │  └─ SPF/DKIM/DMARC failures
│  └─ Weighted penalty calculation
│
└─ **Attachment Score** (0-100)
  ├─ Source: File risk assessment
  ├─ Sub-scores: file type, macro detection, QR codes
  └─ Escalation for double extensions or mixed high-risk
    ↓
AI PREDICTION (distilbert_model.py)
├─ Text preparation:
│  ├─ Remove all headers
│  ├─ Remove signature blocks ("--", "Sent from iPhone")
│  ├─ Remove quoted email thread ("On ... wrote:")
│  ├─ Remove URLs, emails, IPs (replace with [TOKEN])
│  └─ Normalize whitespace
│
├─ Tokenization:
│  ├─ Split text into 512-token chunks (25% overlap)
│  └─ Load token IDs via transformer tokenizer
│
├─ Inference:
│  ├─ Run each chunk through DistilBERT
│  ├─ Extract phishing probability (sigmoid or softmax)
│  └─ Aggregate: max(probabilities) across all chunks
│
└─ Output:
   ├─ label: "phishing" or "legit" (threshold: 0.50)
   ├─ score: probability (0.0-1.0)
   └─ confidence: higher of (score, 1-score)
    ↓
FINAL FUSION SCORE (scoring.py: compute_composite_score)
├─ Composite rule-based score:
│  ├─ technical × 0.34
│  ├─ social × 0.29
│  ├─ domain × 0.27
│  ├─ linguistic × 0.10
│  └─ Sum = 0-100
│
├─ AI score (DistilBERT):
│  └─ Convert probability to 0-100 scale
│
├─ Fusion (weighted average):
│  └─ (rule_score × 0.58) + (ai_score × 0.42) = 0-100
│
├─ Attachment factor:
│  └─ If attachment_score > 70: escalate final score
│
└─ Risk classification:
   ├─ 0-5: Safe
   ├─ 5-35: Low
   ├─ 35-65: Medium
   ├─ 65-85: High
   └─ 85-100: Critical
    ↓
RESPONSE CONSTRUCTION (analyzer.py)
└─ Return JSON with:
   ├─ email_id (UUID)
   ├─ analysis_timestamp
   ├─ risk_score (0-100)
   ├─ risk_category (Safe/Low/Medium/High/Critical)
   ├─ signals breakdown (technical, linguistic, social, etc.)
   ├─ flagged_urls (with explanations)
   ├─ attachment_analysis
   ├─ header_analysis
   ├─ ai_prediction (label, score, confidence)
   ├─ recommendations (user-facing advice)
   └─ raw_evidence (detailed findings)
```

### **Concrete Example: Phishing Email Analysis**

**Input Email**:
```
From: support@appleid-verify.com
To: user@gmail.com
Subject: Important: Verify Your Apple ID Account

Dear User,

Your Apple ID has been temporarily suspended due to unusual activity.
Please click the link below to verify your identity immediately:

https://appleid-verify.com/login/verify?session=abc123

Regards,
Apple Support Team
```

**Processing Steps**:

1. **Parser** → Extract headers, body, URLs
   - From: support@appleid-verify.com
   - URL: https://appleid-verify.com/login/verify...

2. **URL Analysis**
   - Domain: appleid-verify.com
   - Check domain_reputation.json → Not blacklisted (but should be flagged)
   - Check url_heuristics.json → Not suspicious TLD, not shortener
   - Check homograph: "appleid-verify" vs known brand "appleid"
   - → ISSUE: Homograph attack detected (+42 points)

3. **NLP Analysis**
   - Search keyword_profiles.json for matches:
     - "account suspended": +25 (contextual_keywords)
     - "unusual activity": +21 (keyword_high)
     - "verify": +18 (keyword_verify)
     - "immediately": +19 (keyword_urgency)
   - → Total: ~83 raw NLP score

4. **Header Validation**
   - From domain: appleid-verify.com
   - Does not match known Apple domain (apple.com)
   - SPF check: Likely fails or spoofed
   - → Header spoofing detected

5. **Attachment Analysis**
   - No attachments → attachment_score = 0

6. **Scoring**:
   ```
   Technical Score:  42 (homograph attack) + 20 (suspicious domain) = 62
   Linguistic Score: min(83/10000 * 35, 35) = ~29
   Social Score:    42 (urgency + verify combos)
   Domain Score:    70 (brand mismatch + spoofing)
   Attachment:       0
   
   Rule-based: (62×0.34) + (42×0.29) + (70×0.27) + (29×0.10)
            = 21.08 + 12.18 + 18.9 + 2.9 = 55.06 ≈ 55
   ```

7. **AI Prediction**:
   - DistilBERT processes normalized text
   - Identifies credential lure patterns
   - Returns: label="phishing", score=0.72

8. **Final Fusion**:
   ```
   AI Score: 0.72 × 100 = 72
   Final: (55 × 0.58) + (72 × 0.42) 
        = 31.9 + 30.24 = 62.14 ≈ 62
   
   Risk Category: HIGH
   ```

9. **Recommendations**:
   - "Do not click the link"
   - "Apple will never ask for sensitive info via email"
   - "Verify accounts through official Apple website"

---

## 🤖 AI/ML Components

### **DistilBERT Model Integration**

**Model Details**:
- **Architecture**: DistilBERT (distilled BERT-base)
- **Repository**: Hugging Face Hub (`Mrr-Khalito/email-threat-distilbert`)
- **Tasks**: Binary classification (phishing vs. legitimate)
- **Input**: Email text (normalized, chunked)
- **Output**: Phishing probability (0.0-1.0)

**Model Lifecycle**:

1. **Initialization** (main.py startup):
   - Load model in background (non-blocking) if `MODEL_PRELOAD_ON_STARTUP=true`
   - Or load on first request if `MODEL_PRELOAD_ON_STARTUP=false`
   - Timeout: 15 seconds for startup

2. **Inference Request**:
   - Normalize email text (remove headers, signatures, metadata)
   - Chunk text into 512-token segments
   - Run each chunk through model
   - Return max probability across chunks

3. **Shutdown**:
   - Unload model from GPU/CPU
   - Clear GPU cache (if CUDA)
   - Garbage collect

**Performance Characteristics**:
- **Latency**: ~100-500ms per email (depends on text length)
- **Memory**: ~400-600MB (GPU) or ~1-2GB (CPU)
- **Throughput**: ~5-20 emails/sec (single GPU)

**Limitations**:
- Chunking strategy (max probability) may miss low-confidence signals
- Trained on specific dataset (may not generalize to all phishing types)
- Does not interpret NLP scores (black-box prediction)
- Requires external dependencies (torch, transformers)

---

## ⚠️ Current Limitations & Issues

### **Performance Issues**

1. **Slow Model Startup**
   - **Issue**: DistilBERT initialization takes 10-15 seconds
   - **Impact**: First request experiences latency; delays health checks
   - **Root Cause**: Downloading model weights from HF (if not cached)
   - **Mitigation**: Model preloads in background; already implemented

2. **Inefficient Data Loading**
   - **Issue**: JSON files (analysis_profile, keyword_profiles) loaded on every module import
   - **Impact**: Startup time increases with file size
   - **Solution**: Move to singleton pattern, cache at module level (already done)

3. **Synchronous URL Fetching**
   - **Issue**: Live URL analysis blocks on HTTP requests (3-7 second timeout)
   - **Impact**: Can slow overall analysis if many URLs present
   - **Solution**: Already implemented as async concurrent analysis, but could be optimized further

4. **QR Code Decoding Overhead**
   - **Issue**: OpenCV/pyzbar QR decoding runs on all image attachments
   - **Impact**: Can be slow for large images or many attachments
   - **Solution**: Add early termination for non-QR images

### **Data Quality & Coverage Issues**

1. **Blacklist Staleness**
   - **Issue**: domain_reputation.json is static, not updated in real-time
   - **Impact**: Zero-day phishing domains not detected until manual update
   - **Solution**: Integrate live threat feeds (URLhaus, Phishtank)

2. **Incomplete Brand Dictionary**
   - **Issue**: KNOWN_BRAND_ROOTS may miss emerging brands or regional variations
   - **Impact**: Brand impersonation attacks may not be detected
   - **Solution**: Expand brand database, auto-generate from registered trademarks

3. **Keyword Profile Maintenance**
   - **Issue**: keyword_profiles.json requires manual curation
   - **Impact**: New phishing tactics not reflected until manual update
   - **Solution**: ML-based keyword extraction from phishing samples

4. **URL Heuristics Bias**
   - **Issue**: Suspicious TLD list is generic (blocks all .ru, .xyz)
   - **Impact**: False positives for legitimate .ru domains
   - **Solution**: Context-aware filtering (reputation history, trust indicators)

### **Architectural Issues**

1. **Tight Coupling**
   - **Issue**: analyzer.py, scoring.py, nlp_rules.py have deep interdependencies
   - **Impact**: Difficult to test modules in isolation, refactoring risky
   - **Solution**: Extract shared interfaces, use dependency injection

2. **Hardcoded Constants**
   - **Issue**: Magic numbers throughout (e.g., score thresholds, weights, timeouts)
   - **Impact**: Difficult to tune system without code changes
   - **Solution**: Move all constants to configuration files

3. **Inconsistent Error Handling**
   - **Issue**: Some functions return None on error, others raise exceptions
   - **Impact**: Unpredictable behavior, hard to debug
   - **Solution**: Standardize error handling strategy (e.g., Result types)

4. **Missing Input Validation**
   - **Issue**: Many functions assume valid input (URLs, domains, JSON)
   - **Impact**: Silent failures or cryptic errors
   - **Solution**: Add comprehensive input validation at entry points

### **Security & Scalability Issues**

1. **No Rate Limiting**
   - **Issue**: API accepts unlimited requests from any origin
   - **Impact**: Vulnerable to DOS attacks
   - **Solution**: Implement rate limiting (requests per IP/user)

2. **No Request Logging**
   - **Issue**: No audit trail of submitted emails
   - **Impact**: Cannot investigate abuse or track suspicious patterns
   - **Solution**: Add structured logging with email metadata (not content)

3. **ML Model in Memory**
   - **Issue**: DistilBERT stays loaded in memory even when unused
   - **Impact**: High memory cost for long-running servers
   - **Solution**: Implement lazy loading with timeout-based unloading

4. **No Database Persistence**
   - **Issue**: Analysis results not stored; cannot track email over time
   - **Impact**: Cannot build user history or detection statistics
   - **Solution**: Add PostgreSQL/MongoDB backend

---

## 🚀 Improvement Opportunities

### **Performance Optimizations**

1. **Model Quantization**
   - Quantize DistilBERT to int8 (4x smaller, 2x faster)
   - Expected impact: 50% reduction in latency and memory

2. **Response Caching**
   - Cache analysis results by email hash (SHA256)
   - Benefit: Instant results for duplicate emails

3. **Batch Processing**
   - Support batch endpoints for analyzing multiple emails
   - Benefit: Better GPU utilization, amortized startup overhead

4. **Streaming Responses**
   - Stream results as background analysis completes
   - Benefit: Better UX, don't block on slowest analysis

5. **TensorFlow Lite / ONNX Export**
   - Export DistilBERT to TF-Lite for edge (mobile/browser)
   - Benefit: Offline analysis capability

### **Accuracy & Coverage Improvements**

1. **Ensemble Scoring**
   - Train additional models (RoBERTa, XLNet)
   - Combine predictions for higher accuracy

2. **Live Threat Intelligence Integration**
   - Subscribe to URLhaus, Phishtank APIs for real-time blacklist
   - Update domain_reputation.json hourly

3. **Feedback Loop**
   - Collect user feedback on false positives/negatives
   - Retrain model quarterly with user data

4. **Context-Aware Scoring**
   - Track user's typical email patterns
   - Penalize anomalies (new sender, unusual links)

5. **Multi-Language Support**
   - Localize keyword_profiles for Spanish, Chinese, Arabic, etc.
   - Benefit: Global phishing detection

### **Maintainability & Robustness**

1. **Modularization**
   - Split analyzer.py (too large: 1400+ lines)
   - Create email_parser.py, attachment_analyzer.py, qr_analyzer.py

2. **Configuration Management**
   - Move all magic numbers to YAML config files
   - Support hot-reload of config changes

3. **Type Safety**
   - Add full type hints to all functions
   - Enable mypy strict mode

4. **Comprehensive Testing**
   - Add unit tests for each module (~70% coverage)
   - Add integration tests for end-to-end flows
   - Add performance benchmarks

5. **Documentation**
   - Auto-generate API docs (Swagger/OpenAPI)
   - Add architecture decision records (ADRs)
   - Create diagrams for data flow

### **Scalability & Deployment**

1. **Horizontal Scaling**
   - Dockerize application
   - Deploy multiple instances behind load balancer
   - Use Redis for shared cache

2. **Microservice Decomposition**
   - Separate analyzer → URL analyzer, NLP analyzer, ML inference
   - Independent scaling of bottlenecks
   - Enables technology diversity (Python, Go, Rust)

3. **Async Job Queue**
   - Use Celery/RabbitMQ for async analysis
   - Return job ID immediately, poll for results
   - Enables long email attachments (currently 1MB limit)

4. **Time Series Analytics**
   - Track phishing trends over time
   - Identify emerging attack patterns
   - Alert on unusual campaign activity

### **User Experience**

1. **Explainability**
   - Provide reasoning for each signal (why flagged?)
   - Show confidence intervals for scores
   - Add "learn more" links for phishing techniques

2. **Customization**
   - Allow users to whitelist domains/senders
   - Tune sensitivity (conservative vs. aggressive)
   - Export allowlist/blocklist

3. **Batch Analysis API**
   - Support CSV upload for analyzing multiple emails
   - Generate report with statistics
   - Export flagged emails

4. **Browser Extension**
   - Integrate with Gmail, Outlook, Apple Mail
   - Real-time analysis for each email
   - One-click reporting to security team

---

## 📮 API Overview

### **Endpoints**

#### **GET /health**
Returns system health and model status.

**Response**:
```json
{
    "status": "ok",
    "model_status": "ready|loading|not_loaded|error",
    "model_ready": true,
    "model_loading": false,
    "model_error": null,
    "uptime_seconds": 45.23,
    "model": {
        "available": true,
        "loading": false,
        "device": "cuda",
        "threshold": 0.5,
        "max_length": 512,
        "load_error": null,
        "load_duration_seconds": 12.34
    }
}
```

#### **GET /ready**
Waits for model to be ready, returns 503 if not available.

**Response**:
```json
{
    "status": "ready"
}
```

#### **POST /analyze**
Analyzes email provided as JSON.

**Request**:
```json
{
    "email_text": "From: sender@example.com\r\nTo: user@gmail.com\r\n\r\nEmail content..."
}
```

**Response**:
```json
{
    "email_id": "550e8400-e29b-41d4-a716-446655440000",
    "timestamp": "2025-01-15T10:30:45Z",
    "summary": {
        "risk_score": 75,
        "risk_level": "High",
        "should_block": true,
        "summary": "High phishing risk: homograph attack + urgency signals + suspicious attachment"
    },
    "email_metadata": {
        "from": "sender@appleid-verify.com",
        "to": "user@gmail.com",
        "subject": "Verify Your Apple ID",
        "date": "2025-01-15T10:25:00Z"
    },
    "technical_analysis": {
        "score": 62,
        "flagged_urls": [...],
        "details": {...}
    },
    "linguistic_analysis": {
        "score": 29,
        "matched_keywords": [...]
    },
    "social_analysis": {
        "score": 42,
        "signals": [...]
    },
    "domain_analysis": {
        "score": 70,
        "spoofing_detected": true
    },
    "attachment_analysis": {
        "score": 0,
        "items": []
    },
    "ai_prediction": {
        "source": "distilbert",
        "label": "phishing",
        "score": 0.72,
        "confidence": 0.72
    },
    "recommendations": [
        "Do not click any links",
        "Do not reply with personal information",
        "Mark as phishing in your mail client"
    ],
    "evidence": {
        "technical": [...],
        "linguistic": [...],
        "social": [...]
    }
}
```

#### **POST /analyze-file**
Analyzes email from uploaded .eml or .txt file.

**Request**: Multipart form data with file upload

**Response**: Same as `/analyze`

#### **GET /model**
Returns detailed model status information.

**Response**:
```json
{
    "status": "ready|loading|error|not_loaded",
    "ready": true,
    "loading": false,
    "error": null,
    "info": {
        "available": true,
        "device": "cuda",
        "threshold": 0.5,
        "max_length": 512,
        "load_error": null,
        "load_duration_seconds": 12.34,
        "source": "hf",
        "repo": "Mrr-Khalito/email-threat-distilbert"
    }
}
```

### **Request/Response Format**

**Status Codes**:
- `200 OK` - Analysis successful
- `400 Bad Request` - Invalid request (empty email, bad format)
- `413 Payload Too Large` - File exceeds size limit
- `500 Internal Server Error` - Analysis failed (see error message)
- `503 Service Unavailable` - Model not ready

**Error Response**:
```json
{
    "detail": "Email content cannot be empty"
}
```

---

## 📝 Configuration & Environment Variables

### **Model Configuration**
```bash
# HuggingFace Repository
DISTILBERT_HF_REPO_ID=Mrr-Khalito/email-threat-distilbert

# HF Authentication (for private repos)
DISTILBERT_HF_TOKEN=hf_xxxxxxxxxxxx

# Model Device
DISTILBERT_DEVICE=cuda  # or 'cpu'

# Phishing threshold (default: 0.50)
PHISHING_THRESHOLD=0.50

# Max token length (default: 512)
DISTILBERT_MAX_LENGTH=512

# Auto-load model on first request
DISTILBERT_AUTOLOAD=true
```

### **Server Configuration**
```bash
# Host and port
HOST=0.0.0.0
PORT=8000

# API metadata
API_TITLE=MailGuardAI API
API_VERSION=1.0.0

# CORS configuration
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173

# Request limits
MAX_UPLOAD_BYTES=1048576        # 1 MB
MAX_EMAIL_TEXT_CHARS=250000     # 250 KB

# Model startup
MODEL_PRELOAD_ON_STARTUP=true
MODEL_WARMUP=false
MODEL_STARTUP_TIMEOUT_SECONDS=15
MODEL_REQUEST_WAIT_SECONDS=30
MODEL_VERBOSE=false

# Logging
LOG_LEVEL=info
```

---

## ⚡ Running the System

### **Basic Startup**
```bash
# Install dependencies
pip install -r requirements.txt

# Run server
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# With reload (development)
python -m uvicorn app.main:app --reload
```

### **Docker**
```bash
# Build
docker build -t email-threat-analyzer .

# Run
docker run -p 8000:8000 \
  -e DISTILBERT_DEVICE=cpu \
  -e MODEL_PRELOAD_ON_STARTUP=true \
  email-threat-analyzer
```

### **Requirements**
- Python 3.9+
- FastAPI
- transformers (Hugging Face)
- torch
- PIL/Pillow (optional, for QR code images)
- OpenCV (optional, for QR decoding)
- pyzbar (optional, for QR decoding)

---

## 📊 Summary

The **Email Threat Analyzer** is a production-grade threat detection system combining rule-based heuristics, NLP analysis, and transformer-based AI to identify phishing and malicious emails. It provides:

✅ **Multi-factor scoring** (Technical, Linguistic, Social, Domain, Attachment)  
✅ **Advanced URL analysis** (DNS, reputation, TLD, shorteners, live inspection)  
✅ **Social engineering detection** (urgency, authority, credential lures)  
✅ **Attachment risk assessment** (file types, macros, QR codes)  
✅ **ML integration** (DistilBERT phishing classifier)  
✅ **Async API** (FastAPI with concurrent processing)  

**Current State**: Functional, well-structured Python backend with modular analysis pipeline

**Key Improvements Needed**: Performance optimization (quantization, caching), data pipeline (live threat feeds), scalability (microservices), testing, type safety

---

**Last Updated**: January 2025  
**System Architecture**: Hybrid Rule-Based + ML  
**Core Programming Language**: Python 3.9+  
**ML Framework**: PyTorch + Hugging Face Transformers
