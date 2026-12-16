import inspect
import re
from typing import Any, Dict, List, Optional, Tuple
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from nsplusthon import SoroushClient
from nsplusthon.sessions import StringSession

app = FastAPI()


class SendCodeRequest(BaseModel):
    phone: str


class SignInRequest(BaseModel):
    phone: str
    phone_code_hash: str
    code: str


class LatestCodeRequest(BaseModel):
    session_string: str
    phone: Optional[str] = ""


pending_clients: Dict[str, SoroushClient] = {}
pending_hashes: Dict[str, str] = {}


@app.get("/")
def health():
    return {"status": "ok", "service": "soroush-auth-bridge"}


@app.post("/send_code")
async def send_code(req: SendCodeRequest):
    phone = req.phone.strip()
    if not phone:
        raise HTTPException(status_code=400, detail="phone is required")

    old_client = pending_clients.pop(phone, None)
    if old_client is not None:
        try:
            await old_client.disconnect()
        except Exception:
            pass

    client = SoroushClient(StringSession())
    try:
        await client.connect()
        sent = await client.send_code_request(phone)
        code_hash = (
            getattr(sent, "phone_code_hash", None)
            or getattr(sent, "code_hash", None)
            or getattr(sent, "hash", None)
            or ""
        )
        pending_clients[phone] = client
        pending_hashes[phone] = str(code_hash)
        return {
            "ok": True,
            "phone": phone,
            "phone_code_hash": str(code_hash),
        }
    except Exception as e:
        try:
            await client.disconnect()
        except Exception:
            pass
        raise HTTPException(status_code=400, detail=str(e))


async def _call_sign_in(client: SoroushClient, phone: str, code: str, code_hash: str):
    sig = inspect.signature(client.sign_in)
    params = set(sig.parameters.keys())
    params.discard("self")

    kw: Dict[str, Any] = {}
    if "phone" in params:
        kw["phone"] = phone
    elif "phone_number" in params:
        kw["phone_number"] = phone

    if "code" in params:
        kw["code"] = code
    elif "phone_code" in params:
        kw["phone_code"] = code
    elif "otp" in params:
        kw["otp"] = code

    if code_hash:
        if "phone_code_hash" in params:
            kw["phone_code_hash"] = code_hash
        elif "code_hash" in params:
            kw["code_hash"] = code_hash
        elif "hash" in params:
            kw["hash"] = code_hash

    if kw:
        return await client.sign_in(**kw)

    if code_hash:
        try:
            return await client.sign_in(phone, code, code_hash)
        except TypeError:
            return await client.sign_in(phone, code_hash, code)
    return await client.sign_in(phone, code)


@app.post("/sign_in")
async def sign_in(req: SignInRequest):
    phone = req.phone.strip()
    code = req.code.strip()
    code_hash = req.phone_code_hash.strip() or pending_hashes.get(phone, "").strip()

    if not phone or not code:
        raise HTTPException(status_code=400, detail="phone and code are required")

    client = pending_clients.get(phone)
    if client is None:
        client = SoroushClient(StringSession())
        await client.connect()

    try:
        await _call_sign_in(client, phone, code, code_hash)
        me = await client.get_me()
        session_str = client.session.save()

        try:
            await client.disconnect()
        except Exception:
            pass

        pending_clients.pop(phone, None)
        pending_hashes.pop(phone, None)

        return {
            "ok": True,
            "session_string": session_str,
            "me": {
                "id": getattr(me, "id", ""),
                "first_name": getattr(me, "first_name", ""),
                "username": getattr(me, "username", ""),
            },
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


def _extract_code_from_text(text: str) -> str:
    if not text:
        return ""
    labeled = re.search(
        r"(?:کد\s*(?:سروش|ورود|تایید)?|ورود\s*به\s*سروش|login\s*code)[^0-9]{0,30}(\d{5,6})(?!\d)",
        text,
        re.IGNORECASE,
    )
    if labeled:
        return labeled.group(1)

    if any(w in text.lower() for w in ["کد", "ورود", "تایید", "سروش", "soroush", "login", "code"]):
        m = re.search(r"(?<!\d)(\d{6}|\d{5})(?!\d)", text)
        if m:
            return m.group(1)
    return ""


def _scan_messages_for_code(obj: Any, base_score: int = 0) -> Tuple[Optional[str], int]:
    best_code: Optional[str] = None
    best_score = -1

    if isinstance(obj, dict):
        score = base_score
        for k in ("date", "time", "timestamp", "id", "message_id", "last_message_id"):
            val = obj.get(k)
            if isinstance(val, (int, float)) and val > score:
                score = int(val)

        for v in obj.values():
            if isinstance(v, str):
                found = _extract_code_from_text(v)
                if found and score >= best_score:
                    best_code = found
                    best_score = score
            elif isinstance(v, (dict, list)):
                sub_code, sub_score = _scan_messages_for_code(v, score)
                if sub_code and sub_score >= best_score:
                    best_code = sub_code
                    best_score = sub_score

    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sub_code, sub_score = _scan_messages_for_code(item, base_score + idx)
            if sub_code and sub_score >= best_score:
                best_code = sub_code
                best_score = sub_score

    return best_code, best_score


async def _find_latest_login_code(client: SoroushClient) -> str:
    # تلاش ۱: متدهای رایج دریافت پیام یا گفتگو در کلاینت
    method_candidates: List[str] = [
        "get_messages",
        "iter_messages",
        "get_dialogs",
        "iter_dialogs",
    ]
    for m_name in method_candidates:
        fn = getattr(client, m_name, None)
        if not callable(fn):
            continue
        try:
            res = fn(limit=10)
            if inspect.isawaitable(res):
                res = await res
            items = []
            if hasattr(res, "__aiter__"):
                async for item in res:
                    items.append(item)
                    if len(items) >= 10:
                        break
            elif isinstance(res, list):
                items = res[:10]

            for idx, item in enumerate(items):
                txt = (
                    getattr(item, "message", None)
                    or getattr(item, "text", None)
                    or getattr(item, "raw_text", None)
                    or str(item)
                )
                found = _extract_code_from_text(txt)
                if found:
                    return found
        except Exception:
            continue

    # تلاش ۲: اگر متد خام/ارسال درخواست وجود داشت، ساختار را اسکن کن
    raw_attr = getattr(client, "__dict__", {})
    code, _ = _scan_messages_for_code(raw_attr, 0)
    return code or ""


@app.post("/get_code")
@app.post("/latest_code")
async def get_latest_code(req: LatestCodeRequest):
    session_str = req.session_string.strip()
    if not session_str:
        raise HTTPException(status_code=400, detail="session_string is required")

    client = SoroushClient(StringSession(session_str))
    try:
        await client.connect()
        code = await _find_latest_login_code(client)
        if not code:
            raise HTTPException(status_code=404, detail="Login code not found in recent messages")
        return {
            "ok": True,
            "code": code,
            "phone": (req.phone or "").strip(),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass
