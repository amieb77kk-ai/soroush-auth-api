import inspect
from typing import Dict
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

    # تلاش ۱: مچ کردن دقیق اسم پارامترها با امضای واقعی متد sign_in
    kw = {}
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

    # تلاش ۲: حالت پوزیشنال رایج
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
