import logging
import os
from typing import List, Literal

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from groq import Groq
from pydantic import BaseModel, Field, field_validator, model_validator

from guardrails.normalize import normalize_text
from limiter import CHAT_LIMIT, TRANSCRIBE_LIMIT, limiter, spend_ai_call
from auth import authenticate
from starlette.concurrency import run_in_threadpool
from services.rag import generate_rag_response

log = logging.getLogger("source_trace.chat")
router = APIRouter(prefix="/api/v1/chat", tags=["chat"])

MAX_MESSAGE_CHARS = 2000  # a question
MAX_ANSWER_CHARS = 8000  # an earlier answer sent back (the model may write ~1024 tokens)
# The frontend sends only the recent signed pairs; anything older is trimmed here too.
MAX_MESSAGES = 40
MAX_AUDIO_BYTES = 5 * 1024 * 1024
MIN_AUDIO_BYTES = 1024


class Message(BaseModel):
    # Only the two conversation roles: a client must never be able to inject "system".
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=MAX_ANSWER_CHARS)
    # Server-issued HMAC for assistant turns; unsigned or forged turns are dropped.
    sig: str | None = Field(default=None, max_length=64)
    # The position the server gave this question/answer pair (signed with it).
    turn: int | None = Field(default=None, ge=0, le=100_000)
    # The text exactly as received, kept server-side only so screening can see
    # tricks (e.g. chat-template tokens) that normalisation removes.
    raw_content: str | None = Field(default=None, exclude=True)

    @model_validator(mode="before")
    @classmethod
    def keep_raw(cls, data):
        if isinstance(data, dict):
            data = {**data, "raw_content": data.get("content") if isinstance(data.get("content"), str) else None}
        return data

    @field_validator("content")
    @classmethod
    def clean(cls, v: str) -> str:
        # NFKC, invisible/bidi/tag characters, control characters, chat-template tokens.
        v = normalize_text(v)
        if not v:
            raise ValueError("Message is empty.")
        return v

    @model_validator(mode="after")
    def question_length(self):
        if self.role == "user" and len(self.raw_content or self.content) > MAX_MESSAGE_CHARS:
            raise ValueError(f"Questions can be at most {MAX_MESSAGE_CHARS} characters.")
        return self


class ChatRequest(BaseModel):
    messages: List[Message] = Field(min_length=1, max_length=MAX_MESSAGES)
    # Random id for this conversation (one per page session); signed history is bound to it.
    conversation_id: str = Field(default="default", pattern=r"^[A-Za-z0-9-]{1,64}$")

    @field_validator("messages")
    @classmethod
    def ends_with_user(cls, v: List[Message]) -> List[Message]:
        if v[-1].role != "user":
            raise ValueError("The last message must be the user's question.")
        return v


@router.post("/")
@limiter.limit(CHAT_LIMIT)
async def chat_with_documents(request: Request, body: ChatRequest):
    # No HTML-escaping here on purpose: escaping belongs at output, and the
    # frontend renders every answer as plain text (React escapes it), so
    # escaping input would only corrupt the text ("&" -> "&amp;").
    user_id = await authenticate(request)
    # The pipeline (embedding, model call) is blocking: run it off the event loop.
    # Per-user limits and the global budget are spent inside it, only if the
    # request passes screening and is about to reach the model.
    response = await run_in_threadpool(
        generate_rag_response, body.messages, user_id, body.conversation_id, lambda: spend_ai_call(user_id)
    )
    if isinstance(response, dict) and response.get("status") == "error":
        raise HTTPException(status_code=502, detail="The answer service is unavailable. Try again shortly.")
    return response


# Audio containers browsers produce with MediaRecorder, identified by their first bytes.
_AUDIO_SIGNATURES = {
    "webm": (b"\x1a\x45\xdf\xa3",),  # Chrome, Firefox, Edge
    "ogg": (b"OggS",),  # Firefox
    "mp4": (b"ftyp",),  # Safari (checked at offset 4)
}


def _audio_kind(head: bytes) -> str | None:
    if head.startswith(_AUDIO_SIGNATURES["webm"][0]):
        return "webm"
    if head.startswith(_AUDIO_SIGNATURES["ogg"][0]):
        return "ogg"
    if head[4:8] == _AUDIO_SIGNATURES["mp4"][0]:
        return "mp4"
    return None


async def _read_capped(file: UploadFile, limit: int) -> bytes:
    """Read an upload in chunks and stop as soon as it exceeds `limit` bytes."""
    buf = bytearray()
    while chunk := await file.read(64 * 1024):
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(status_code=413, detail="Recording is too long (max 5 MB).")
    return bytes(buf)


@router.post("/transcribe")
@limiter.limit(TRANSCRIBE_LIMIT)
async def transcribe_audio(request: Request, file: UploadFile = File(...)):
    user_id = await authenticate(request)
    declared = (file.content_type or "").split(";")[0].strip().lower()
    if declared not in {"audio/webm", "audio/ogg", "audio/mp4", "video/webm", "application/octet-stream"}:
        raise HTTPException(status_code=415, detail="Unsupported audio format.")
    audio = await _read_capped(file, MAX_AUDIO_BYTES)
    kind = _audio_kind(audio[:12])
    if not kind:
        raise HTTPException(status_code=415, detail="Unsupported audio format.")
    if len(audio) < MIN_AUDIO_BYTES:  # far too short to hold speech; don't spend a model call on it
        raise HTTPException(status_code=400, detail="That recording is too short. Hold the button a little longer.")
    spend_ai_call(user_id)

    def _transcribe():
        client = Groq(api_key=os.environ["GROQ_API_KEY"], timeout=30, max_retries=1)
        return client.audio.transcriptions.create(file=(f"audio.{kind}", audio), model="whisper-large-v3")

    try:
        transcription = await run_in_threadpool(_transcribe)
    except Exception:
        log.exception("Transcription failed")
        raise HTTPException(status_code=502, detail="Voice input is unavailable right now. Type your question instead.")
    return {"text": normalize_text(transcription.text or "")[:MAX_MESSAGE_CHARS]}
