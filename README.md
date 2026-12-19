# Scam Radar (स्कैम रडार / स्कॅम रडार) 🛡️🇮🇳

**Scam Radar** is a web application designed specifically for India to protect citizens and their families from rampant cyber fraud. It allows users to analyze suspicious SMS messages, WhatsApp forwards, UPI collect requests, emails, and voice notes in real-time.

Powered by **Google Gemini Flash** via the `google-genai` SDK, Scam Radar extracts key indicators, evaluates scam likelihood, cross-references live Indian cybercrime reports via Google Search grounding, and provides immediate emergency reporting steps.

---

## 🚀 Key Features

- **3 Input Modes**:
  1. **Screenshot Upload**: SMS, WhatsApp chat, or UPI request screens (with mobile camera support, capped at 5 MB).
  2. **Text Paste**: Directly paste suspicious text or try pre-loaded real Indian scam patterns (KYC block, Electricity bill, Digital arrest, Telegram task jobs).
  3. **Voice Note**: Record a voice note right inside the browser or upload an audio recording (`.webm`, `.mp3`, `.m4a`, `.wav`).
- **Live 4-Step Analysis Strip**:
  - **READ**: Gemini multimodal vision/audio extracts raw text, sender IDs, phone numbers, links, and UPI IDs.
  - **JUDGE**: Returns structured JSON with risk score (0-100), verdict, scam type, verbatim red flags, actionable advice, simple explanation, and family warning.
  - **CHECK**: A separate Gemini call with **Google Search grounding** queries recent Indian cybercrime advisories, police bulletins, and Sanchar Saathi / Chakshu reports.
  - **ACT**: Displays safety guidance, direct one-tap call to **1930** (`tel:1930`), official reporting link to [cybercrime.gov.in](https://cybercrime.gov.in), and a ready-to-share WhatsApp warning for family.
- **True Parallel Execution**:
  - `JUDGE` (JSON mode) and `CHECK` (Google Search grounding) run concurrently using `asyncio.gather` for minimal latency.
- **Multilingual UI & AI Outputs**:
  - Full interface toggle and AI responses in **English**, **Hindi (हिंदी)**, and **Marathi (मराठी)**.
- **Red Flag Inline Highlighting**:
  - The extracted message is displayed with suspicious phrases highlighted directly inline. Hovering or tapping a highlighted phrase reveals why it is dangerous.
- **Safety & Privacy First**:
  - **Automatic Risk Escalation**: Any message requesting an OTP, Bank PIN, CVV, or UPI collect approval is automatically rated at least `LIKELY_SCAM` with a risk score of ≥ 80.
  - **Zero Storage**: User messages, screenshots, and audio recordings are processed ephemerally in memory and never stored.
  - **Responsible AI Disclaimer**: Explicitly states: *"This is guidance, not a guarantee. When in doubt, don't pay or share OTP."*

---

## 🛠️ Technology Stack

- **Backend**: Python 3.12+, FastAPI (single file `main.py` + `requirements.txt`)
- **Frontend**: Single static `index.html` served by FastAPI (Vanilla HTML5, CSS3, ES6 JavaScript, mobile-first design, warm editorial typography, no frameworks, no purple gradients)
- **AI SDK**: `google-genai` (Python SDK) using Gemini Flash
- **Deployment**: Docker container on Google Cloud Run (`asia-south1` region)

---

## 📋 Project Structure

```
Scam Radar/
├── main.py              # FastAPI server, endpoints, and Gemini workflow
├── index.html           # Single-file frontend (Vanilla JS + CSS)
├── requirements.txt     # Python dependencies
├── Dockerfile           # Production container definition (python:3.12-slim, uvicorn on $PORT)
├── .env.example         # Template for environment variables
└── README.md            # Documentation, setup & deployment instructions
```

---

## ⚙️ Local Development Setup

### 1. Prerequisites
- Python 3.12 or newer installed.
- A Gemini API key from [Google AI Studio](https://aistudio.google.com/).

### 2. Clone & Install Dependencies
```bash
git clone <repository-url>
cd "Scam Radar"

# Create and activate a virtual environment (recommended)
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install requirements
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Edit `.env` with your API key:
```env
GEMINI_API_KEY=your_actual_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash
PORT=8080
```

### 4. Run the Development Server
```bash
uvicorn main:app --reload --port 8080
```
Open your browser and navigate to:
```
http://localhost:8080
```

---

## 🐳 Docker Build & Run

### 1. Build the Docker Image
```bash
docker build -t scam-radar .
```

### 2. Run the Container
```bash
docker run -p 8080:8080 --env-file .env scam-radar
```
Navigate to `http://localhost:8080` to access the application.

---

## ☁️ Deploying to Google Cloud Run (asia-south1)

Scam Radar is configured for deployment to **Google Cloud Run** in the Mumbai region (`asia-south1`).

### Option A: Direct Source Deployment with `gcloud`
Run the following command in the project directory:
```bash
# Set your Google Cloud Project
gcloud config set project YOUR_PROJECT_ID

# Set target region to Mumbai (asia-south1)
gcloud config set run/region asia-south1

# Deploy directly from source
gcloud run deploy scam-radar \
  --source . \
  --region asia-south1 \
  --platform managed \
  --set-env-vars GEMINI_API_KEY="YOUR_GEMINI_API_KEY",GEMINI_MODEL="gemini-2.5-flash" \
  --allow-unauthenticated
```

### Option B: Build with Artifact Registry & Deploy
```bash
# 1. Create an Artifact Registry Docker repository (if not already created)
gcloud artifacts repositories create scam-radar-repo \
  --repository-format=docker \
  --location=asia-south1 \
  --description="Scam Radar Docker Repository"

# 2. Build and submit the container image
gcloud builds submit --tag asia-south1-docker.pkg.dev/YOUR_PROJECT_ID/scam-radar-repo/scam-radar:latest

# 3. Deploy to Cloud Run
gcloud run deploy scam-radar \
  --image asia-south1-docker.pkg.dev/YOUR_PROJECT_ID/scam-radar-repo/scam-radar:latest \
  --region asia-south1 \
  --platform managed \
  --set-env-vars GEMINI_API_KEY="YOUR_GEMINI_API_KEY",GEMINI_MODEL="gemini-2.5-flash" \
  --allow-unauthenticated
```

Cloud Run will assign a public HTTPS URL (e.g. `https://scam-radar-xyz-el.a.run.app`).

---

## 🧪 Common Indian Scams Covered

1. **Electricity Bill Disconnection Scam**:
   > *"Dear consumer your electricity power will be disconnected tonight at 9.30 pm from electricity office because your previous month bill was not update..."*
2. **Bank Account / KYC Block APK Scam**:
   > *"Dear Customer, your SBI Bank account has been suspended due to pending KYC. Click here to update PAN: http://sbi-kyc-verify.apk and verify OTP to avoid block."*
3. **Digital Arrest Threat**:
   > *"URGENT: This is Mumbai Crime Branch / CBI. A parcel sent in your Aadhaar name containing narcotics was seized at Mumbai Airport. Join WhatsApp video call immediately or police will arrest you within 2 hours."*
4. **Part-time Telegram / YouTube Like Task Scam**:
   > *"Earn Rs. 3,500 to Rs. 8,000 daily by simply liking YouTube videos and rating hotels on Google Maps. No investment needed. Send message to WhatsApp..."*
5. **UPI Collect Request Scam**:
   > *"Scan this QR code to receive Rs. 2,000 cashback" or "Approve collect request on PhonePe / GPay to claim lottery prize."*

---

## 🔒 Security & Guardrails

- **API Key Isolation**: `GEMINI_API_KEY` is loaded strictly server-side through environment variables and is **never** transmitted to the client browser.
- **Upload Cap**: Uploads are validated and capped at 5 MB in both client-side JavaScript and FastAPI backend.
- **MIME Validation**: Restricts input to valid image (`png`, `jpg`, `jpeg`, `webp`) and audio (`webm`, `mp3`, `m4a`, `wav`, `ogg`) formats.
- **Strict Guardrails**: Messages requesting OTP, PIN, CVV, or payment approval are automatically escalated to at least `LIKELY_SCAM`.

---

## 📞 Emergency Indian Cybercrime Helplines

- **National Cybercrime Helpline**: Dial `1930`
- **National Cybercrime Portal**: [https://cybercrime.gov.in](https://cybercrime.gov.in)
- **Sanchar Saathi / Chakshu Portal**: [https://sancharsaathi.gov.in](https://sancharsaathi.gov.in)
