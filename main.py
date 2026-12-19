import os
import re
import json
import asyncio
import urllib.parse
from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field

from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

from google import genai
from google.genai import types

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

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB limit
DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

LANGUAGE_NAMES = {
    "en": "English",
    "hi": "Hindi (हिंदी)",
    "mr": "Marathi (मराठी)"
}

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
    lang_name = LANGUAGE_NAMES.get(language, "English")

    system_instruction = (
        "You are Scam Radar, a fraud analyst for everyday Indian users, many of them first-time smartphone users.\n"
        "Analyze the message given (text, screenshot or audio transcript). You know common Indian scams: "
        "fake KYC or bank account block, UPI collect requests disguised as refunds, electricity disconnection, "
        "fake courier or customs parcel, digital arrest and fake police or CBI calls, task and part-time job scams, "
        "Telegram investment groups, loan app harassment, lottery and KBC prizes, fake customer care numbers.\n"
        "Rules:\n"
        "- Quote red flags exactly as written in the message.\n"
        "- Real banks never ask for OTP, PIN, CVV or UPI PIN. Receiving money never needs you to enter a PIN. "
        "If the message asks for OTP, PIN, CVV, or a UPI collect approval, always rate at least LIKELY_SCAM.\n"
        "- Urgency, threats, shortened or odd links, personal mobile numbers claiming to be a bank, "
        "and requests to install apps (AnyDesk, TeamViewer, APK files) are strong signals.\n"
        "- If there is not enough information, say SUSPICIOUS and explain what is missing. Do not guess.\n"
        "- Write in the requested language in very simple words, short sentences, like explaining to a parent.\n"
        "- Check spelling and grammar carefully. Use plain text only: never use markdown, asterisks, or numbered templates.\n"
        "- Keep JSON keys strictly in English. Write all human-readable values (explanation, what_to_do, family_warning, and red_flags[].why) in the requested language.\n"
        "- what_to_do must be concrete: what to ignore, what to block, who to call (1930), and what to do if money was already sent (call 1930 immediately, within the first hour matters most).\n"
        "- Output only valid JSON matching the schema."
    )

    judge_prompt = f"""Requested language: {lang_name} (code: {language})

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
    lang_name = LANGUAGE_NAMES.get(language, "English")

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
        f"Write the summary in {lang_name} with correct spelling and plain sentences (no markdown, no asterisks, no bullet numbers).\n"
        "Respond in EXACTLY this two-line format and nothing else. Do not invent sources.\n"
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
        status_match = re.search(r"STATUS\s*:\s*(reported|not_found|unclear|yes|no)", raw_text, flags=re.IGNORECASE)
        if status_match:
            val = status_match.group(1).lower()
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
            "summary": summary or "No live reports found, but the pattern matches known scams.",
            "sources": sources[:6]
        }
    except Exception as e:
        return {
            "status": "unclear",
            "summary": "No live reports found, but the pattern matches known scams.",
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
    return JSONResponse(content=result)


@app.post("/api/analyze/stream")
async def analyze_message_stream(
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
