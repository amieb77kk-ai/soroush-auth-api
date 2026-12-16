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

    # الگوی دقیق متن اعلان ورود سروش‌پلاس (فارسی و انگلیسی)
    patterns = [
        r"کد\s*ورود\s*به\s*حساب\s*کاربری\s*سروش\s*[پ+]?لاس\s*[:：\-]?\s*(\d{4,8})(?!\d)",
        r"SoroushPlus\s*account\s*login\s*code\s*[:：\-]?\s*(\d{4,8})(?!\d)",
        r"(?:کد\s*(?:سروش|ورود|تایید)?|ورود\s*به\s*سروش|login\s*code)[^0-9]{0,50}(\d{4,8})(?!\d)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return m.group(1)

    if any(w in text.lower() for w in ["سروش", "soroush", "login code", "کد ورود", "حساب کاربری"]):
        m = re.search(r"(?<!\d)(\d{6}|\d{5}|\d{4})(?!\d)", text)
        if m:
            return m.group(1)

    return ""


async def _invoke_flexible(fn: Any, *args, **kwargs) -> Any:
    try:
        sig = inspect.signature(fn)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        filtered_kw = kwargs if has_var_kw else {k: v for k, v in kwargs.items() if k in params}
        res = fn(*args, **filtered_kw)
    except Exception:
        try:
            res = fn(*args)
        except Exception:
            res = fn()

    if inspect.isawaitable(res):
        res = await res
    return res


async def _collect_from_result(res: Any, limit: int = 30) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    items: List[Any] = []

    if res is None:
        return out

    if hasattr(res, "__aiter__"):
        async for item in res:
            items.append(item)
            if len(items) >= limit:
                break
    elif isinstance(res, list):
        items = res[:limit]
    elif isinstance(res, dict):
        items = [res]
    else:
        items = [res]

    for idx, item in enumerate(items):
        score = 100000 - idx
        if isinstance(item, dict):
            for k in ("date", "time", "timestamp", "id", "message_id"):
                val = item.get(k)
                if isinstance(val, (int, float)) and val > 0:
                    score = int(val)
                    break
            txt = " ".join(str(v) for v in item.values() if isinstance(v, (str, int, float)))
        else:
            for attr in ("date", "time", "timestamp", "id", "message_id"):
                val = getattr(item, attr, None)
                if isinstance(val, (int, float)) and val > 0:
                    score = int(val)
                    break
            txt = (
                getattr(item, "message", None)
                or getattr(item, "text", None)
                or getattr(item, "raw_text", None)
                or getattr(item, "content", None)
                or getattr(item, "body", None)
                or str(item)
            )

        code = _extract_code_from_text(str(txt))
        if code:
            out.append((code, score))

    return out


async def _find_latest_login_code(client: SoroushClient) -> Tuple[str, List[str]]:
    seen_texts: List[str] = []
    candidates: List[Tuple[str, int]] = []

    # ۱) تلاش برای گرفتن لیست گفتگوها و پیدا کردن چت اعلانات سرویس / سروش
    dialog_methods = ["get_dialogs", "iter_dialogs", "get_chats"]
    dialogs: List[Any] = []
    for dm in dialog_methods:
        fn = getattr(client, dm, None)
        if not callable(fn):
            continue
        try:
            res = await _invoke_flexible(fn, limit=30)
            if hasattr(res, "__aiter__"):
                async for d in res:
                    dialogs.append(d)
            elif isinstance(res, list):
                dialogs.extend(res)
            if dialogs:
                break
        except Exception:
            continue

    # مرتب‌سازی چت‌ها طوری که اعلانات سرویس و سروش در اولویت باشند
    prioritized_dialogs: List[Any] = []
    other_dialogs: List[Any] = []
    for d in dialogs:
        d_str = str(getattr(d, "title", "") or getattr(d, "name", "") or d).lower()
        if any(k in d_str for k in ["اعلانات", "سرویس", "سروش", "soroush", "service", "notification"]):
            prioritized_dialogs.append(d)
        else:
            other_dialogs.append(d)

    ordered_targets = prioritized_dialogs + other_dialogs[:15]

    msg_methods = ["get_messages", "iter_messages", "get_history"]
    for mm in msg_methods:
        fn = getattr(client, mm, None)
        if not callable(fn):
            continue

        # خواندن پیام‌های هر چت هدف
        for target in ordered_targets:
            peer = (
                getattr(target, "entity", None)
                or getattr(target, "input_entity", None)
                or getattr(target, "dialog", None)
                or getattr(target, "chat", None)
                or getattr(target, "id", None)
                or getattr(target, "object_guid", None)
                or target
            )
            try:
                res = await _invoke_flexible(fn, peer, entity=peer, chat_id=peer, object_guid=peer, limit=20)
                found_list = await _collect_from_result(res, limit=20)
                candidates.extend(found_list)
                if found_list:
                    break
            except Exception:
                continue

        # خواندن عمومی بدون peer در صورت وجود
        try:
            res_all = await _invoke_flexible(fn, limit=25)
            found_all = await _collect_from_result(res_all, limit=25)
            candidates.extend(found_all)
        except Exception:
            pass

        if candidates:
            break

    # اگر از لیست گفتگوها هم کد در متن دیالوگ بود، جمع کن
    if dialogs:
        d_codes = await _collect_from_result(dialogs, limit=30)
        candidates.extend(d_codes)
        for d in dialogs[:5]:
            s = str(getattr(d, "title", "") or getattr(d, "last_message", "") or d)
            if s and len(seen_texts) < 5:
                seen_texts.append(s[:80])

    if not candidates:
        return "", seen_texts

    # انتخاب جدیدترین کد بر اساس بیشترین امتیاز/زمان/ایندکس
    best_code, _ = max(candidates, key=lambda item: item[1])
    return best_code, seen_texts


@app.post("/get_code")
@app.post("/latest_code")
async def get_latest_code(req: LatestCodeRequest):
    session_str = req.session_string.strip()
    if not session_str:
        raise HTTPException(status_code=400, detail="session_string is required")

    client = SoroushClient(StringSession(session_str))
    try:
        await client.connect()
        code, seen = await _find_latest_login_code(client)
        if not code:
            raise HTTPException(
                status_code=404,
                detail=f"Login code not found. Samples: {seen}",
            )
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
            
