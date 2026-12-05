import hashlib
import os
import uuid
from datetime import datetime, timezone
from typing import List, Optional

import joblib
import numpy as np
from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from auth import current_user, router as auth_router
from database import EvidenceItem, Incident, SessionLocal, User, init_db
from link_check import analyze_links, worst_risk
from train_model import train

init_db()
if not os.path.exists("harassment_model_v3.joblib"):
    train()

model = joblib.load("harassment_model_v3.joblib")
UPLOAD_DIR = "vault_files"
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = FastAPI(title="Kelelash SafeSpace API", version="3.0.0")
app.include_router(auth_router)

# Open CORS for local hackathon use (frontend served from another port / file://).
# Restrict allow_origins before any real deployment.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------- Schemas ----------
class AnalyzeRequest(BaseModel):
    text: str
    perpetrator_handle: Optional[str] = None


class LinkFinding(BaseModel):
    url: str
    host: str
    risk_level: str
    reasons: List[str]


class AnalyzeResponse(BaseModel):
    category: str
    risk_level: str
    confidence: float
    flagged_phrases: List[str]
    escalation_warning: Optional[str]
    safety_recommendations: List[str]
    links: List[LinkFinding] = []


# ---------- Helpers ----------
SAFETY_PLAYBOOKS = {
    "Threats & Intimidation": [
        "Do not reply or engage with the sender.",
        "Preserve this message immediately in EvidenceVault with its timestamp.",
        "Lock down personal profile visibility and remove location/workplace details.",
        "Consider reporting threats of physical harm or extortion to local authorities.",
    ],
    "Cyberstalking": [
        "Audit your social media accounts for active location sharing or tagged photos.",
        "Document repeated contact attempts across dates to establish a pattern.",
        "Mute rather than immediately block if you need to safely collect ongoing evidence.",
        "Check device permissions and enable two-factor authentication (2FA).",
    ],
    "Sexual Harassment": [
        "Capture screenshots showing the sender's username and profile URL before blocking.",
        "Report the account using the platform's non-consensual sexual content policy.",
        "Save the record in EvidenceVault in case the sender deletes their account.",
    ],
    "Cyberbullying": [
        "Restrict comments and message requests from non-followers.",
        "Save abusive messages to your incident log before muting or blocking.",
        "Reach out to a trusted friend, HR representative, or support network.",
    ],
    "Suspicious Link": [
        "Do not open, forward, or reply to the link, even just to see what it is.",
        "Take a screenshot that shows the whole message and the sender, then save it in your vault. The link is saved as plain text and cannot be opened from there.",
        "If you already opened it: close the page, do not type any password, then sign out of your accounts on all devices and change your passwords.",
        "If an app or file was downloaded, delete it and look in Settings for apps you do not recognise. A trusted person or a phone shop can help you check.",
        "Turn on two-step verification (2FA) for your email, Telegram and social media accounts.",
    ],
    "Safe": [
        "No immediate threat detected. Stay mindful of unsolicited links or requests.",
    ],
}


def extract_triggers(text: str, predicted_class: str) -> List[str]:
    """Explainable AI: top n-grams contributing to the predicted class."""
    clf = model.named_steps["clf"]
    if predicted_class == "Safe" or predicted_class not in clf.classes_:
        return []  # "Suspicious Link" comes from the link detector, not the text model
    vectorizer = model.named_steps["tfidf"]
    feature_names = vectorizer.get_feature_names_out()
    class_idx = list(clf.classes_).index(predicted_class)

    vec = vectorizer.transform([text])
    scored = []
    for idx in vec.nonzero()[1]:
        weight = clf.coef_[class_idx][idx] * vec[0, idx]
        if weight > 0:
            scored.append((feature_names[idx], weight))
    scored.sort(key=lambda x: x[1], reverse=True)
    return [term for term, _ in scored[:4]]


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


import re  # noqa: E402

# Safety net: clear threats must never be rated "Safe", even when the ML model has never seen the words.
_NEG = re.compile(r"(never|n't|\bnot\b|\bno\b)\W+(?:\w+\W+){0,2}$")
RULES = [
    ("Threats & Intimidation", 92.0, [
        r"\b(?:kill|murder|stab|shoot|strangle|choke|burn|beat|hurt|rape|slap|punch|attack|destroy|ruin|finish|harm|damage|injure|wound|smash|crush|assault|abuse|torture|poison|drown)\w*\s+(?:\w+\s+){0,2}(?:you|u|ya|yourself|her)\b",
        r"\b(?:hurt|harm|damage|injure|break|smash|crush|burn|destroy|ruin|cut)\w*\s+your\s+(?:face|body|arm|arms|leg|legs|neck|head|hands?|bones|throat|life|family|house|home|car|career|reputation)\b",
        r"\bphysically\s+(?:\w+\s+){0,2}(?:you|your)\b", r"\b(?:you|your)\b\s+(?:\w+\s+){0,3}physically\b",
        r"\bteach you a lesson\b", r"\bmake you bleed\b", r"\bknock\w*\s+you\s+out\b", r"\bput you in (?:the )?hospital\b",
        r"\byou(?:'ll| will) not (?:leave|survive|live)\b",
        r"\bi know where you (?:live|work|study|stay)\b", r"\bwatch your back\b",
        r"\byou(?:'ll| will| are going to|'re going to) (?:regret|pay|die)\b", r"\byou(?:'re| are) (?:dead|finished)\b",
        r"\bmake you (?:pay|regret|suffer)\b",
        r"\b(?:leak|post|share|expose|publish)\w*\s+(?:\w+\s+){0,2}your\s+(?:private|nude|naked|intimate|explicit|home)\b",
        r"እገድል\w*", r"\begedi?l\w*"]),
    ("Sexual Harassment", 90.0, [
        r"\bsend\s+(?:me\s+)?(?:\w+\s+)?(?:nudes?|naked|explicit)\b", r"\bshow me your (?:body|boobs|breasts)\b",
        r"\bsleep with me\b", r"\bwant to see you naked\b"]),
    ("Cyberstalking", 60.0, [
        r"\bi(?:'m| am) (?:watching|following|tracking) you\b", r"\bi (?:saw|see) you (?:at|in|on|today|yesterday|near|walking)\b",
        r"\b(?:checking|tracking|watching) your (?:location|stories|profile)\b", r"\bcan(?:'t|not) (?:get rid of|escape|hide from) me\b"]),
    ("Cyberbullying", 60.0, [
        r"\byou(?:'re| are| r) (?:so |such a |really )?(?:ugly|stupid|worthless|pathetic|useless|disgusting|loser|fat|idiot|trash)\b",
        r"\bnobody (?:likes|wants|cares about) you\b", r"\b(?:slut|whore|bitch)\b"]),
]


_REASSURE = re.compile(r"\b(?:never|would not|wouldn't|will not|won't|do not|don't)\s+(?:\w+\s+){0,2}(?:hurt|harm|kill)\b", re.I)


_FRIENDLY = re.compile(
    r"\b(?:i love you|love you|miss you|thank(?:s| you)|how are you|good (?:morning|night|evening|afternoon)|hello|hi there|"
    r"hope you|take care|i(?:'m| am) here (?:for|to)|here to (?:help|protect|support)|proud of you|happy birthday|"
    r"congrat\w*|god bless|see you (?:soon|tomorrow)|are you (?:ok|okay|safe))\b", re.I)


def rule_check(text: str):
    for cat, conf, pats in RULES:
        hits = []
        for p in pats:
            for m in re.finditer(p, text, re.I):
                if cat.startswith("Threats") and _NEG.search(text[: m.start()].lower()[-30:]):
                    continue
                hits.append(m.group(0).strip())
        if hits:
            return cat, list(dict.fromkeys(hits))[:4], conf
    return None


# ---------- Endpoints ----------
@app.get("/")
def root():
    return {"service": "SafeSpace API", "docs": "/docs"}


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_message(
    payload: AnalyzeRequest, db: Session = Depends(get_db), user: User = Depends(current_user)
):
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="Message text cannot be empty.")

    probs = model.predict_proba([payload.text])[0]
    classes = model.classes_
    best_idx = int(np.argmax(probs))
    category = str(classes[best_idx])
    confidence = round(float(probs[best_idx]) * 100, 1)
    rule = rule_check(payload.text)
    rule_phrases = []
    if rule:
        category, rule_phrases, confidence = rule
    elif _REASSURE.search(payload.text):
        category, confidence = "Safe", 70.0
    elif (
        _FRIENDLY.search(payload.text)
        or confidence < 60
        or model.named_steps["tfidf"].transform([payload.text]).nnz == 0
    ):
        # Friendly wording, low model confidence, or no known harmful words: do not raise a false alarm.
        category, confidence = "Safe", 75.0

    # Links are rated from their text only. SafeSpace never opens or visits them.
    links = analyze_links(payload.text)
    link_risk = worst_risk(links)
    if category == "Safe" and link_risk in ("High", "Medium"):
        category = "Suspicious Link"
        confidence = 90.0 if link_risk == "High" else 70.0

    if category == "Suspicious Link":
        risk_level = link_risk
    elif category == "Safe":
        risk_level = "Low"
    elif category == "Threats & Intimidation" or confidence >= 65.0 or link_risk == "High":
        risk_level = "High"
    else:
        risk_level = "Medium"

    escalation_warning = None
    handle = (payload.perpetrator_handle or "").strip()
    if handle:
        prior_count = (
            db.query(Incident)
            .filter(Incident.user_id == user.id, Incident.perpetrator_handle.ilike(handle))
            .count()
        )
        if prior_count > 0:
            escalation_warning = (
                f"Pattern Alert: '{handle}' already appears in {prior_count} prior "
                f"incident(s). Repeated contact may indicate cyberstalking."
            )
            if risk_level == "Low":
                risk_level = "Medium"

    recommendations = list(SAFETY_PLAYBOOKS.get(category, SAFETY_PLAYBOOKS["Safe"]))
    if link_risk in ("High", "Medium") and category != "Suspicious Link":
        recommendations.insert(0, "This message also contains a risky link. Do not open it, even to see what it is.")

    return AnalyzeResponse(
        category=category,
        risk_level=risk_level,
        confidence=confidence,
        flagged_phrases=rule_phrases or extract_triggers(payload.text, category),
        escalation_warning=escalation_warning,
        safety_recommendations=recommendations,
        links=links,
    )


@app.post("/api/vault/preserve")
async def preserve_evidence(
    title: str = Form(...),
    perpetrator_handle: str = Form(...),
    platform: str = Form(...),
    message_text: str = Form(...),
    ai_category: str = Form(...),
    ai_risk_level: str = Form(...),
    ai_explanation: str = Form(...),
    screenshot: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    incident = (
        db.query(Incident)
        .filter(
            Incident.user_id == user.id,
            Incident.perpetrator_handle == perpetrator_handle.strip(),
            Incident.platform == platform.strip(),
        )
        .first()
    )
    if not incident:
        incident = Incident(
            user_id=user.id,
            title=title.strip(),
            perpetrator_handle=perpetrator_handle.strip(),
            platform=platform.strip(),
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

    text_hash = compute_sha256(message_text.encode("utf-8"))
    db.add(EvidenceItem(
        incident_id=incident.id,
        evidence_type="message",
        content_or_filename=message_text,
        sha256_hash=text_hash,
        ai_category=ai_category,
        ai_risk_level=ai_risk_level,
        ai_explanation=ai_explanation,
    ))

    file_hash = None
    if screenshot and screenshot.filename:
        file_bytes = await screenshot.read()
        file_hash = compute_sha256(file_bytes)
        safe_name = f"{uuid.uuid4().hex}_{os.path.basename(screenshot.filename)}"
        saved_path = os.path.join(UPLOAD_DIR, safe_name)
        with open(saved_path, "wb") as f:
            f.write(file_bytes)
        db.add(EvidenceItem(
            incident_id=incident.id,
            evidence_type="screenshot",
            content_or_filename=screenshot.filename,
            file_path=saved_path,
            sha256_hash=file_hash,
            ai_category=ai_category,
            ai_risk_level=ai_risk_level,
            ai_explanation="Attached visual screenshot evidence",
        ))

    db.commit()

    return {
        "status": "preserved",
        "incident_id": incident.id,
        "text_sha256": text_hash,
        "screenshot_sha256": file_hash,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/incidents")
def list_incidents(db: Session = Depends(get_db), user: User = Depends(current_user)):
    incidents = (
        db.query(Incident)
        .filter(Incident.user_id == user.id)
        .order_by(Incident.created_at.desc())
        .all()
    )
    return [
        {
            "id": inc.id,
            "title": inc.title,
            "perpetrator_handle": inc.perpetrator_handle,
            "platform": inc.platform,
            "created_at": inc.created_at.isoformat(),
            "evidence_count": len(inc.evidence_items),
            "evidence_items": [
                {
                    "id": i.id,
                    "type": i.evidence_type,
                    "content": i.content_or_filename,
                    "sha256_hash": i.sha256_hash,
                    "ai_category": i.ai_category,
                    "ai_risk_level": i.ai_risk_level,
                    "ai_explanation": i.ai_explanation,
                    "captured_at": i.captured_at.isoformat(),
                }
                for i in inc.evidence_items
            ],
        }
        for inc in incidents
    ]


# ---------- Tamper detection ----------
from fastapi.responses import FileResponse  # noqa: E402


@app.get("/api/vault/verify/{incident_id}")
def verify_incident(incident_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Re-hash every stored record and compare with the fingerprint saved at capture time."""
    inc = db.query(Incident).filter(Incident.id == incident_id, Incident.user_id == user.id).first()
    if not inc:
        raise HTTPException(404, "Incident not found.")
    results = []
    for item in inc.evidence_items:
        try:
            if item.evidence_type == "screenshot":
                if not item.file_path or not os.path.exists(item.file_path):
                    status = "missing"
                else:
                    with open(item.file_path, "rb") as f:
                        status = "match" if compute_sha256(f.read()) == item.sha256_hash else "mismatch"
            else:
                status = "match" if compute_sha256(item.content_or_filename.encode("utf-8")) == item.sha256_hash else "mismatch"
        except OSError:
            status = "missing"
        results.append({"id": item.id, "status": status})
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "all_ok": all(r["status"] == "match" for r in results),
        "items": results,
    }


@app.get("/api/vault/file/{item_id}")
def get_file(item_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    item = (
        db.query(EvidenceItem).join(Incident)
        .filter(EvidenceItem.id == item_id, Incident.user_id == user.id).first()
    )
    if not item or not item.file_path or not os.path.exists(item.file_path):
        raise HTTPException(404, "File not found.")
    return FileResponse(item.file_path)


@app.delete("/api/account")
def delete_account(db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Privacy: permanently remove the user, their incidents, records and saved files."""
    for inc in db.query(Incident).filter(Incident.user_id == user.id).all():
        for item in inc.evidence_items:
            if item.file_path and os.path.exists(item.file_path):
                os.remove(item.file_path)
        db.delete(inc)
    db.delete(db.get(User, user.id))
    db.commit()
    return {"status": "deleted"}