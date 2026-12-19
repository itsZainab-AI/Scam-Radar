import os
import re
import copy
import json
import sqlite3
import asyncio
import urllib.parse
from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field

from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

from google import genai
from google.genai import types

import db

try:
    load_dotenv()
except UnicodeDecodeError:
    load_dotenv(encoding="utf-16")

app = FastAPI(
    title="Scam Radar India",
    description="Real-time Indian Cyber Fraud & Suspicious Message Detection App",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

db.init_db()

SESSION_COOKIE_NAME = "scam_radar_session"
SESSION_MAX_AGE = db.SESSION_DAYS * 24 * 60 * 60
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB limit
DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

LANGUAGE_NAMES = {
    "en": "English",
    "hi": "Hindi (हिंदी)",
    "mr": "Marathi (मराठी)"
}


def normalize_language(language: Optional[str]) -> str:
    lang = (language or "en").strip().lower()
    return lang if lang in LANGUAGE_NAMES else "en"


def build_language_rule(language: str) -> str:
    lang_name = LANGUAGE_NAMES.get(normalize_language(language), "English")
    return (
        f"Write every human readable field in {lang_name}. "
        "Use very simple everyday words, short sentences, the way you would explain to a parent. "
        "Keep JSON keys, enum values (verdict, scam_type codes), URLs, phone numbers, UPI IDs "
        "and the exact quoted phrases from the message unchanged."
    )

# --- Pydantic Schemas ---
class ReadSchema(BaseModel):
    message_text: str = Field(description="Exact plain message text only. No markdown, no asterisks, no bullet labels.")
    sender: Optional[str] = Field(default=None, description="Exact sender ID or phone number ONLY if explicitly present in the message/screenshot. Otherwise null. Never invent one.")
    urls: List[str] = Field(default_factory=list, description="Extracted web links or domains")
    phones: List[str] = Field(default_factory=list, description="Extracted phone numbers")
    upi_ids: List[str] = Field(default_factory=list, description="Extracted UPI IDs like name@okaxis")
    amounts: List[str] = Field(default_factory=list, description="Extracted monetary amounts")


class RedFlag(BaseModel):
    quote: str = Field(description="Exact verbatim words from the message")
    why: str = Field(description="Plain reason why this phrase or detail is dangerous")

class ExtractedEntities(BaseModel):
    urls: List[str] = Field(default_factory=list, description="Extracted web links or domain names")
    phones: List[str] = Field(default_factory=list, description="Extracted mobile/telephone numbers or sender IDs")
    upi_ids: List[str] = Field(default_factory=list, description="Extracted UPI handles like @okaxis, @ybl, @paytm")
    amounts: List[str] = Field(default_factory=list, description="Extracted monetary amounts (e.g. ₹5,000, Rs 50000)")

class JudgeSchema(BaseModel):
    risk_score: int = Field(ge=0, le=100, description="Overall risk score from 0 to 100")
    verdict: Literal["SCAM", "LIKELY_SCAM", "SUSPICIOUS", "LIKELY_SAFE"]
    scam_type: Literal[
        "KYC/bank block",
        "UPI collect request",
        "Fake job/task",
        "Lottery/prize",
        "Courier/customs",
        "Electricity bill",
        "Investment/crypto",
        "Loan app",
        "Digital arrest",
        "Other"
    ]
    red_flags: List[RedFlag] = Field(description="List of red flag phrases with verbatim quotes and reasons")
    extracted: ExtractedEntities = Field(description="Extracted URLs, phone numbers, UPI IDs, and amounts")
    what_to_do: List[str] = Field(description="3 to 4 actionable steps to stay safe")
    explanation: str = Field(description="3 short sentences, simple words")
    family_warning: str = Field(description="short WhatsApp-ready message")


class TranslateRequest(BaseModel):
    result: Dict[str, Any]
    target_language: Literal["en", "hi", "mr"]


class TranslateOutputSchema(BaseModel):
    explanation: str = Field(description="Translated explanation in simple everyday words")
    red_flags_why: List[str] = Field(default_factory=list, description="Translated list of red flag reasons in the exact same order and count")
    what_to_do: List[str] = Field(default_factory=list, description="Translated list of action steps in the exact same order and count")
    family_warning: str = Field(description="Translated short WhatsApp-ready warning message")
    check_summary: str = Field(default="", description="Translated live check summary, or empty string if input was empty")


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    preferred_language: Literal["en", "hi", "mr"] = "en"


class LoginRequest(BaseModel):
    email: str
    password: str


class ProfileUpdateRequest(BaseModel):
    name: Optional[str] = None
    preferred_language: Optional[Literal["en", "hi", "mr"]] = None


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


def set_session_cookie(response: Response, raw_token: str, request: Request) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def get_optional_user(request: Request) -> Optional[Dict[str, Any]]:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    return db.get_user_by_session_token(raw_token)


def require_user(request: Request) -> Dict[str, Any]:
    user = get_optional_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in to continue.")
    return user


def get_genai_client() -> genai.Client:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(
            status_code=500,
            detail="GEMINI_API_KEY is not configured on the server. Please set GEMINI_API_KEY in your .env or environment variables."
        )
    return genai.Client(api_key=api_key)


def enforce_safety_guardrails(judge_data: Dict[str, Any], message_text: str) -> Dict[str, Any]:
    """
    Safety Rule: If the message asks for OTP, PIN, CVV, or a UPI collect approval,
    always rate at least LIKELY_SCAM.
    """
    text_lower = message_text.lower()
    otp_pin_triggers = [
        "otp", "one time password", "one-time password", "verification code",
        "pin", "upi pin", "cvv", "collect request", "approve request",
        "approve payment", "scan qr to receive", "enter pin to receive",
        "debit card pin", "atm pin", "netbanking password",
        "ओटीपी", "पिन", "सीवीवी", "कलेक्ट रिक्वेस्ट", "पिन प्रविष्ट करा",
        "ओटीपी सामायिक", "पैसे मिळवण्यासाठी पिन"
    ]
    asks_for_sensitive = any(trigger in text_lower for trigger in otp_pin_triggers)

    if asks_for_sensitive:
        current_verdict = judge_data.get("verdict", "SUSPICIOUS")
        current_score = judge_data.get("risk_score", 50)
        if current_verdict in ["SUSPICIOUS", "LIKELY_SAFE"]:
            judge_data["verdict"] = "LIKELY_SCAM"
            judge_data["risk_score"] = max(current_score, 82)
        elif current_verdict == "LIKELY_SCAM" and current_score < 75:
            judge_data["risk_score"] = max(current_score, 80)

    return judge_data


def strip_markdown(text: str) -> str:
    """Remove markdown formatting, asterisks, and numbered template prefixes."""
    if not text:
        return ""
    cleaned = re.sub(r"\*\*(.*?)\*\*", r"\1", text)
    cleaned = re.sub(r"\*(.*?)\*", r"\1", cleaned)
    cleaned = re.sub(r"__(.*?)__", r"\1", cleaned)
    cleaned = re.sub(r"^#{1,6}\s+", "", cleaned, flags=re.MULTILINE)
    cleaned = cleaned.replace("`", "")
    return cleaned.strip()


def extract_entities_regex(text: str) -> Dict[str, List[str]]:
    """Fast regex extraction for direct pasted text."""
    urls = re.findall(r"(?:https?://[^\s,]+|www\.[^\s,]+|[a-zA-Z0-9-]+\.(?:apk|xyz|top|in|com|org|net|co|ly|me)(?:/[^\s,]*)?)", text, flags=re.IGNORECASE)
    upi_ids = re.findall(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b", text)
    # Exclude emails that look like .com/.org/.in domains from UPI IDs
    upi_ids = [u for u in upi_ids if "." not in u.split("@")[-1]]
    phones = re.findall(r"(?:\+91[\s-]?)?[6-9]\d{9}\b|\+\d{1,3}[\s-]?\d{7,12}\b", text)
    amounts = re.findall(r"(?:₹|Rs\.?|INR)\s?[\d,]+(?:\.\d{1,2})?", text, flags=re.IGNORECASE)

    def dedupe(items: List[str]) -> List[str]:
        seen = set()
        out = []
        for item in items:
            val = item.strip(".,;:!?)(")
            if val and val.lower() not in seen:
                seen.add(val.lower())
                out.append(val)
        return out

    return {
        "urls": dedupe(urls),
        "phones": dedupe(phones),
        "upi_ids": dedupe(upi_ids),
        "amounts": dedupe(amounts),
    }


def merge_entities(read_data: Dict[str, Any], judge_extracted: Dict[str, Any]) -> Dict[str, List[str]]:
    """Merge and deduplicate extracted entities from READ and JUDGE."""
    merged: Dict[str, List[str]] = {}
    for key in ["urls", "phones", "upi_ids", "amounts"]:
        seen = set()
        out = []
        for src in (read_data.get(key) or [], (judge_extracted or {}).get(key) or []):
            for item in src:
                val = str(item).strip()
                if val and val.lower() not in seen:
                    seen.add(val.lower())
                    out.append(val)
        merged[key] = out
    return merged


# --- STEP 1: READ (Structured JSON) ---
async def step_read(
    client: genai.Client,
    model_name: str,
    input_type: str,
    text: Optional[str],
    file_bytes: Optional[bytes],
    mime_type: Optional[str]
) -> Dict[str, Any]:
    if input_type == "text":
        if not text or not text.strip():
            raise HTTPException(status_code=400, detail="Please enter some message text to analyze.")
        clean_text = text.strip()
        entities = extract_entities_regex(clean_text)
        return {
            "message_text": clean_text,
            "sender": None,
            "urls": entities["urls"],
            "phones": entities["phones"],
            "upi_ids": entities["upi_ids"],
            "amounts": entities["amounts"],
        }

    if not file_bytes or len(file_bytes) == 0:
        raise HTTPException(status_code=400, detail="No file uploaded. Please provide an image or audio recording.")

    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 5 MB limit. Please upload a smaller file.")

    read_config = types.GenerateContentConfig(
        response_mime_type="application/json",
        response_schema=ReadSchema,
        temperature=0.0
    )

    if input_type == "image":
        allowed_image_types = ["image/png", "image/jpeg", "image/jpg", "image/webp", "image/heic", "image/heif"]
        if mime_type and mime_type.lower() not in allowed_image_types:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported image type: {mime_type}. Please upload PNG, JPG, or WebP."
            )

        prompt = (
            "Extract the message from this screenshot into the JSON schema.\n"
            "Rules:\n"
            "- message_text: exact plain text of the message ONLY. No markdown, no asterisks, no bullet points, no labels like 'Message:' or 'Sender:'.\n"
            "- sender: the exact sender ID, contact name, or phone number ONLY if visibly shown in the screenshot header. Otherwise return null. Never invent one.\n"
            "- Extract any urls, phones, upi_ids, and amounts found in the screenshot."
        )
        part = types.Part.from_bytes(data=file_bytes, mime_type=mime_type or "image/jpeg")
        response = await client.aio.models.generate_content(
            model=model_name,
            contents=[part, prompt],
            config=read_config
        )
    elif input_type == "audio":
        allowed_audio_types = [
            "audio/webm", "audio/mp3", "audio/mpeg", "audio/m4a",
            "audio/x-m4a", "audio/mp4", "audio/wav", "audio/ogg", "audio/aac"
        ]
        if mime_type and mime_type.lower() not in allowed_audio_types and not mime_type.startswith("audio/"):
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported audio type: {mime_type}. Please upload WebM, MP3, M4A, or WAV."
            )

        prompt = (
            "Transcribe this voice note into the JSON schema.\n"
            "Rules:\n"
            "- message_text: accurate plain-text transcription in the original spoken language. No markdown, no asterisks, no labels.\n"
            "- sender: ONLY if the speaker explicitly identifies a sender number/name, otherwise null. Never invent one.\n"
            "- Extract any urls, phones, upi_ids, and amounts spoken in the audio."
        )
        part = types.Part.from_bytes(data=file_bytes, mime_type=mime_type or "audio/webm")
        response = await client.aio.models.generate_content(
            model=model_name,
            contents=[part, prompt],
            config=read_config
        )
    else:
        raise HTTPException(status_code=400, detail=f"Invalid input type: {input_type}")

    raw_json = (response.text or "{}").strip()
    try:
        parsed = json.loads(raw_json)
    except Exception:
        parsed = json.loads(raw_json.strip("` \n").replace("```json", "").replace("```", ""))

    msg = strip_markdown(parsed.get("message_text", ""))
    if not msg:
        raise HTTPException(status_code=422, detail="Could not read any message from the file. Try a clearer image or paste the text.")

    sender = parsed.get("sender")
    if isinstance(sender, str):
        sender = strip_markdown(sender).strip()
        if not sender or sender.lower() in {"null", "none", "unknown", "n/a"}:
            sender = None
    else:
        sender = None

    return {
        "message_text": msg,
        "sender": sender,
        "urls": [str(x).strip() for x in (parsed.get("urls") or []) if str(x).strip()],
        "phones": [str(x).strip() for x in (parsed.get("phones") or []) if str(x).strip()],
        "upi_ids": [str(x).strip() for x in (parsed.get("upi_ids") or []) if str(x).strip()],
        "amounts": [str(x).strip() for x in (parsed.get("amounts") or []) if str(x).strip()],
    }


# --- STEP 2: JUDGE (JSON mode, no tools) ---
async def step_judge(
    client: genai.Client,
    model_name: str,
    message_text: str,
    language: str
) -> Dict[str, Any]:
    language = normalize_language(language)
    lang_name = LANGUAGE_NAMES[language]
    lang_rule = build_language_rule(language)

    system_instruction = (
        "You are Scam Radar, a fraud analyst for everyday Indian users, many of them first-time smartphone users.\n"
        "Analyze the message given (text, screenshot or audio transcript). You know common Indian scams: "
        "fake KYC or bank account block, UPI collect requests disguised as refunds, electricity disconnection, "
        "fake courier or customs parcel, digital arrest and fake police or CBI calls, task and part-time job scams, "
        "Telegram investment groups, loan app harassment, lottery and KBC prizes, fake customer care numbers.\n"
        "Rules:\n"
        "- Quote red flags (red_flags[].quote) verbatim, exactly as written in the original message.\n"
        "- Real banks never ask for OTP, PIN, CVV or UPI PIN. Receiving money never needs you to enter a PIN. "
        "If the message asks for OTP, PIN, CVV, or a UPI collect approval, always rate at least LIKELY_SCAM.\n"
        "- Urgency, threats, shortened or odd links, personal mobile numbers claiming to be a bank, "
        "and requests to install apps (AnyDesk, TeamViewer, APK files) are strong signals.\n"
        "- If there is not enough information, say SUSPICIOUS and explain what is missing. Do not guess.\n"
        f"- {lang_rule}\n"
        "- Fields that MUST be in the requested language: explanation, red_flags[].why, what_to_do[], and family_warning.\n"
        "- Check spelling and grammar carefully. Use plain text only: never use markdown, asterisks, or numbered templates.\n"
        "- what_to_do must be concrete: what to ignore, what to block, who to call (1930), and what to do if money was already sent (call 1930 immediately, within the first hour matters most).\n"
        "- Output only valid JSON matching the schema."
    )

    judge_prompt = f"""Requested language: {lang_name} (code: {language})
{lang_rule}

--- BEGIN MESSAGE ---
{message_text}
--- END MESSAGE ---
"""

    config = types.GenerateContentConfig(
        system_instruction=system_instruction,
        response_mime_type="application/json",
        response_schema=JudgeSchema,
        temperature=0.1
    )

    response = await client.aio.models.generate_content(
        model=model_name,
        contents=judge_prompt,
        config=config
    )

    raw_json = response.text or "{}"
    try:
        parsed = json.loads(raw_json)
    except Exception:
        parsed = json.loads(raw_json.strip("` \n").replace("```json", "").replace("```", ""))

    # Clean any stray markdown in human-readable fields
    parsed["explanation"] = strip_markdown(parsed.get("explanation", ""))
    parsed["family_warning"] = strip_markdown(parsed.get("family_warning", ""))
    parsed["what_to_do"] = [strip_markdown(s) for s in (parsed.get("what_to_do") or []) if strip_markdown(s)]
    for rf in parsed.get("red_flags") or []:
        rf["why"] = strip_markdown(rf.get("why", ""))

    parsed = enforce_safety_guardrails(parsed, message_text)
    return parsed


# --- STEP 3: CHECK (Google Search grounding, NO JSON response_schema) ---
async def step_check(
    client: genai.Client,
    model_name: str,
    judge_data: Dict[str, Any],
    merged_extracted: Dict[str, List[str]],
    language: str
) -> Dict[str, Any]:
    language = normalize_language(language)
    lang_rule = build_language_rule(language)

    scam_type = judge_data.get("scam_type", "Other")
    red_flags = judge_data.get("red_flags", [])
    top_red_flags = ", ".join(
        rf.get("quote", "").strip() for rf in red_flags[:5] if rf.get("quote")
    ) or "None"

    identifiers = []
    if merged_extracted.get("urls"):
        identifiers.append("URLs: " + ", ".join(merged_extracted["urls"]))
    if merged_extracted.get("phones"):
        identifiers.append("Phones: " + ", ".join(merged_extracted["phones"]))
    if merged_extracted.get("upi_ids"):
        identifiers.append("UPI IDs: " + ", ".join(merged_extracted["upi_ids"]))
    extracted_str = " | ".join(identifiers) if identifiers else "None"

    check_prompt = (
        "Using Google Search, find out whether this scam pattern or these identifiers are being reported in India right now.\n"
        f"Scam type: {scam_type}\n"
        f"Key phrases: {top_red_flags}\n"
        f"Links / phones / UPI IDs: {extracted_str}\n"
        f"{lang_rule}\n"
        "Use plain sentences only (no markdown, no asterisks, no bullet numbers). Do not invent sources.\n"
        "Keep the STATUS keyword and its enum value strictly in English (reported, not_found, or unclear), and write SUMMARY in the requested language.\n"
        "Respond in EXACTLY this two-line format and nothing else:\n"
        "STATUS: reported | not_found | unclear\n"
        "SUMMARY: <2 short plain sentences of what recent reports say>"
    )

    config = types.GenerateContentConfig(
        tools=[types.Tool(google_search=types.GoogleSearch())],
        temperature=0.2
    )

    try:
        response = await client.aio.models.generate_content(
            model=model_name,
            contents=check_prompt,
            config=config
        )

        raw_text = (response.text or "").strip()
        status = "unclear"
        summary = ""

        # Parse STATUS and SUMMARY lines cleanly
        status_match = re.search(
            r"STATUS\s*:\s*(reported|not[\s_-]?found|unclear|yes|no)",
            raw_text,
            flags=re.IGNORECASE
        )
        if status_match:
            val = re.sub(r"[\s-]+", "_", status_match.group(1).lower())
            if val in ("reported", "yes"):
                status = "reported"
            elif val in ("not_found", "no"):
                status = "not_found"
            else:
                status = "unclear"

        summary_match = re.search(r"SUMMARY\s*:\s*(.+)", raw_text, flags=re.IGNORECASE | re.DOTALL)
        if summary_match:
            summary = strip_markdown(summary_match.group(1))
        else:
            # Fallback if model didn't include SUMMARY: label
            lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip() and not ln.strip().upper().startswith("STATUS:")]
            summary = strip_markdown(" ".join(lines))

        # Remove any leading "1) " / "2) " numbering if present
        summary = re.sub(r"^\s*\d+\)\s*", "", summary).strip()

        sources = []
        seen_urls = set()

        if response.candidates and response.candidates[0].grounding_metadata:
            metadata = response.candidates[0].grounding_metadata
            chunks = metadata.grounding_chunks or []
            for chunk in chunks:
                if chunk.web and chunk.web.uri:
                    uri = chunk.web.uri
                    if uri not in seen_urls:
                        seen_urls.add(uri)
                        title = (chunk.web.title or "").strip() or urllib.parse.urlparse(uri).netloc
                        sources.append({"title": title, "url": uri})

        return {
            "status": status,
            "summary": summary,
            "sources": sources[:6]
        }
    except Exception as e:
        return {
            "status": "unclear",
            "summary": "",
            "sources": [],
            "error": str(e)
        }


# --- STEP 4: ACT ---
def step_act(
    read_data: Dict[str, Any],
    judge_data: Dict[str, Any],
    check_data: Dict[str, Any],
    merged_extracted: Dict[str, List[str]],
    language: str
) -> Dict[str, Any]:
    family_warning = judge_data.get("family_warning", "").strip()
    whatsapp_encoded = urllib.parse.quote(family_warning)

    return {
        "status": "success",
        "read": read_data,
        "message_text": read_data["message_text"],
        "sender": read_data.get("sender"),
        "extracted": merged_extracted,
        "language": language,
        "judge": judge_data,
        "check": check_data,
        "act": {
            "helpline_phone": "1930",
            "helpline_tel_link": "tel:1930",
            "cybercrime_portal_url": "https://cybercrime.gov.in",
            "sanchar_saathi_url": "https://sancharsaathi.gov.in",
            "whatsapp_share_link": f"https://wa.me/?text={whatsapp_encoded}",
            "disclaimer": "This is guidance, not a guarantee. When in doubt, don't pay or share OTP."
        }
    }


# --- Auth, Profile & History Endpoints ---
@app.post("/api/auth/register")
async def auth_register(req: RegisterRequest, request: Request, response: Response):
    name = (req.name or "").strip()
    email = (req.email or "").strip().lower()
    password = req.password or ""

    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Please enter your name (at least 2 characters).")
    if not EMAIL_REGEX.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters long.")

    try:
        user = db.create_user(name, email, password, normalize_language(req.preferred_language))
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account with this email already exists. Try signing in.")

    token = db.create_session(user["id"])
    set_session_cookie(response, token, request)
    user["scan_count"] = 0
    return {"user": user}


@app.post("/api/auth/login")
async def auth_login(req: LoginRequest, request: Request, response: Response):
    email = (req.email or "").strip().lower()
    password = req.password or ""

    if not email or not password:
        raise HTTPException(status_code=400, detail="Please enter both email and password.")

    user = db.authenticate_user(email, password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = db.create_session(user["id"])
    set_session_cookie(response, token, request)
    user["scan_count"] = db.count_scans(user["id"])
    return {"user": user}


@app.post("/api/auth/logout")
async def auth_logout(request: Request, response: Response):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    db.delete_session(raw_token)
    clear_session_cookie(response)
    return {"ok": True}


@app.get("/api/auth/me")
async def auth_me(request: Request):
    user = get_optional_user(request)
    if not user:
        return {"user": None}
    user["scan_count"] = db.count_scans(user["id"])
    return {"user": user}


@app.patch("/api/auth/profile")
async def auth_update_profile(req: ProfileUpdateRequest, request: Request):
    user = require_user(request)
    new_name = req.name.strip() if req.name is not None else None
    if new_name is not None and len(new_name) < 2:
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters.")

    updated = db.update_user_profile(
        user["id"],
        name=new_name,
        preferred_language=normalize_language(req.preferred_language) if req.preferred_language else None,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="User not found.")
    updated["scan_count"] = db.count_scans(user["id"])
    return {"user": updated}


@app.post("/api/auth/password")
async def auth_change_password(req: PasswordChangeRequest, request: Request):
    user = require_user(request)
    if len(req.new_password or "") < 6:
        raise HTTPException(status_code=400, detail="New password must be at least 6 characters long.")

    current_hash = db.get_token_hash(request.cookies.get(SESSION_COOKIE_NAME))
    ok = db.change_user_password(user["id"], req.current_password, req.new_password, keep_token_hash=current_hash)
    if not ok:
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    return {"ok": True}


@app.get("/api/history")
async def history_list(request: Request):
    user = require_user(request)
    scans = db.list_scans(user["id"], limit=50)
    return {"scans": scans}


@app.get("/api/history/{scan_id}")
async def history_detail(scan_id: int, request: Request):
    user = require_user(request)
    scan = db.get_scan(user["id"], scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"scan": scan}


@app.delete("/api/history/{scan_id}")
async def history_delete(scan_id: int, request: Request):
    user = require_user(request)
    deleted = db.delete_scan(user["id"], scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"ok": True}


@app.delete("/api/history")
async def history_clear(request: Request):
    user = require_user(request)
    db.clear_scans(user["id"])
    return {"ok": True}


# --- API Endpoints ---
@app.get("/api/health")
def health_check():
    api_key_set = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    model = os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)
    return {
        "status": "ok",
        "api_key_configured": api_key_set,
        "model": model,
        "region": "asia-south1"
    }


@app.post("/api/analyze")
async def analyze_message(
    request: Request,
    input_type: str = Form(...),
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    language: str = Form("en")
):
    """
    Standard one-shot analysis endpoint.
    Executes READ, then runs JUDGE and CHECK concurrently via asyncio.gather, then returns ACT.
    """
    # 1. Validate inputs before client init
    if input_type == "text":
        if not text or not text.strip():
            raise HTTPException(status_code=400, detail="Please enter some message text to analyze.")
    elif input_type in ["image", "audio"]:
        if not file:
            raise HTTPException(status_code=400, detail=f"Please provide an {input_type} file or recording.")
    else:
        raise HTTPException(status_code=400, detail=f"Invalid input type: {input_type}")

    language = normalize_language(language)
    user = get_optional_user(request)
    client = get_genai_client()
    model_name = os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)

    file_bytes = None
    mime_type = None
    if file:
        file_bytes = await file.read()
        mime_type = file.content_type

    # 1. READ (Structured JSON)
    read_data = await step_read(client, model_name, input_type, text, file_bytes, mime_type)
    message_text = read_data["message_text"]

    # 2. JUDGE (JSON mode)
    judge_data = await step_judge(client, model_name, message_text, language)
    merged_extracted = merge_entities(read_data, judge_data.get("extracted", {}))

    # 3. CHECK (Google Search grounding using JUDGE outputs)
    check_data = await step_check(client, model_name, judge_data, merged_extracted, language)

    # 4. ACT
    result = step_act(read_data, judge_data, check_data, merged_extracted, language)
    if user:
        try:
            result["scan_id"] = db.save_scan(user["id"], input_type, result)
        except Exception:
            pass
    return JSONResponse(content=result)


@app.post("/api/translate")
async def translate_result(req: TranslateRequest):
    """
    Lightweight translation endpoint for switching language on the result screen.
    Translates ONLY the human-readable fields using Gemini JSON mode without
    re-running analysis or Google Search.
    """
    target_lang = normalize_language(req.target_language)
    lang_name = LANGUAGE_NAMES[target_lang]
    lang_rule = build_language_rule(target_lang)

    updated = copy.deepcopy(req.result or {})
    judge = updated.get("judge") or {}
    check = updated.get("check") or {}
    red_flags = judge.get("red_flags") or []

    payload = {
        "explanation": judge.get("explanation") or "",
        "red_flags_why": [rf.get("why") or "" for rf in red_flags],
        "what_to_do": list(judge.get("what_to_do") or []),
        "family_warning": judge.get("family_warning") or "",
        "check_summary": check.get("summary") or ""
    }

    client = get_genai_client()
    model_name = os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)

    prompt = (
        f"Translate the following JSON values into {lang_name}.\n"
        f"{lang_rule}\n"
        "- Keep helpline numbers (like 1930), URLs, phone numbers, and UPI IDs unchanged.\n"
        "- Keep the exact same array lengths and order for red_flags_why and what_to_do.\n"
        "- If check_summary is an empty string, return an empty string.\n"
        "- Use plain text only: no markdown, no asterisks.\n"
        "- Output valid JSON matching the schema.\n\n"
        f"Input JSON:\n{json.dumps(payload, ensure_ascii=False)}"
    )

    config = types.GenerateContentConfig(
        response_mime_type="application/json",
        response_schema=TranslateOutputSchema,
        temperature=0.1
    )

    try:
        response = await client.aio.models.generate_content(
            model=model_name,
            contents=prompt,
            config=config
        )
        raw_json = (response.text or "{}").strip()
        try:
            translated = json.loads(raw_json)
        except Exception:
            translated = json.loads(raw_json.strip("` \n").replace("```json", "").replace("```", ""))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Translation failed: {str(e)}")

    if "judge" not in updated or not isinstance(updated["judge"], dict):
        updated["judge"] = {}
    if "check" not in updated or not isinstance(updated["check"], dict):
        updated["check"] = {}
    if "act" not in updated or not isinstance(updated["act"], dict):
        updated["act"] = {}

    if translated.get("explanation"):
        updated["judge"]["explanation"] = strip_markdown(translated["explanation"])

    translated_whys = translated.get("red_flags_why") or []
    for idx, rf in enumerate(updated["judge"].get("red_flags") or []):
        if idx < len(translated_whys) and translated_whys[idx]:
            rf["why"] = strip_markdown(translated_whys[idx])

    translated_steps = [strip_markdown(s) for s in (translated.get("what_to_do") or []) if strip_markdown(s)]
    if translated_steps:
        updated["judge"]["what_to_do"] = translated_steps

    if translated.get("family_warning"):
        warn = strip_markdown(translated["family_warning"])
        updated["judge"]["family_warning"] = warn
        updated["act"]["whatsapp_share_link"] = f"https://wa.me/?text={urllib.parse.quote(warn)}"

    if payload["check_summary"] and translated.get("check_summary"):
        updated["check"]["summary"] = strip_markdown(translated["check_summary"])

    updated["language"] = target_lang
    return JSONResponse(content=updated)


@app.post("/api/analyze/stream")
async def analyze_message_stream(
    request: Request,
    input_type: str = Form(...),
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    language: str = Form("en")
):
    """
    Streaming endpoint using Server-Sent Events (SSE).
    Emits live progress events for READ -> JUDGE -> CHECK -> ACT.
    """
    # 1. Validate inputs before starting stream
    if input_type == "text":
        if not text or not text.strip():
            raise HTTPException(status_code=400, detail="Please enter some message text to analyze.")
    elif input_type in ["image", "audio"]:
        if not file:
            raise HTTPException(status_code=400, detail=f"Please provide an {input_type} file or recording.")
    else:
        raise HTTPException(status_code=400, detail=f"Invalid input type: {input_type}")

    language = normalize_language(language)
    user = get_optional_user(request)
    client = get_genai_client()
    model_name = os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)

    file_bytes = None
    mime_type = None
    if file:
        file_bytes = await file.read()
        mime_type = file.content_type

    async def event_generator():
        try:
            # Step 1: READ
            yield f"data: {json.dumps({'step': 'READ', 'status': 'running', 'message': 'Extracting message text and key details...'})}\n\n"
            await asyncio.sleep(0.05)

            read_data = await step_read(client, model_name, input_type, text, file_bytes, mime_type)
            message_text = read_data["message_text"]

            yield f"data: {json.dumps({'step': 'READ', 'status': 'completed', 'read': read_data})}\n\n"
            await asyncio.sleep(0.05)

            # Step 2: JUDGE
            yield f"data: {json.dumps({'step': 'JUDGE', 'status': 'running', 'message': 'Analyzing risk score, verdict & red flags...'})}\n\n"
            await asyncio.sleep(0.05)

            judge_data = await step_judge(client, model_name, message_text, language)
            merged_extracted = merge_entities(read_data, judge_data.get("extracted", {}))

            yield f"data: {json.dumps({'step': 'JUDGE', 'status': 'completed'})}\n\n"
            await asyncio.sleep(0.05)

            # Step 3: CHECK (Google Search grounding using JUDGE scam_type, red_flags & extracted entities)
            yield f"data: {json.dumps({'step': 'CHECK', 'status': 'running', 'message': 'Checking live cybercrime reports & Google Search...'})}\n\n"
            await asyncio.sleep(0.05)

            check_data = await step_check(client, model_name, judge_data, merged_extracted, language)

            yield f"data: {json.dumps({'step': 'CHECK', 'status': 'completed', 'sources_count': len(check_data.get('sources', []))})}\n\n"
            await asyncio.sleep(0.05)

            # Step 4: ACT
            final_result = step_act(read_data, judge_data, check_data, merged_extracted, language)
            if user:
                try:
                    final_result["scan_id"] = db.save_scan(user["id"], input_type, final_result)
                except Exception:
                    pass
            yield f"data: {json.dumps({'step': 'ACT', 'status': 'completed', 'data': final_result})}\n\n"

        except HTTPException as he:
            yield f"data: {json.dumps({'status': 'error', 'detail': he.detail})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status': 'error', 'detail': str(e)})}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/", response_class=HTMLResponse)
async def serve_index():
    index_path = os.path.join(os.path.dirname(__file__), "index.html")
    if not os.path.exists(index_path):
        return HTMLResponse("<h1>index.html not found</h1>", status_code=404)
    return FileResponse(index_path)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8080))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
