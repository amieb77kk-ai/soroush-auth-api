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

    client = SoroushClient(StringSession())
    try:
        await client.connect()
        sent = await client.send_code_request(phone)
        code_hash = getattr(sent, "phone_code_hash", "") or ""
        pending_clients[phone] = client
        pending_hashes[phone] = code_hash
        return {
            "ok": True,
            "phone": phone,
            "phone_code_hash": code_hash,
        }
    except Exception as e:
        try:
            await client.disconnect()
        except Exception:
            pass
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/sign_in")
async def sign_in(req: SignInRequest):
    phone = req.phone.strip()
    code = req.code.strip()
    code_hash = req.phone_code_hash.strip() or pending_hashes.get(phone, "")

    if not phone or not code:
        raise HTTPException(status_code=400, detail="phone and code are required")

    client = pending_clients.get(phone)
    if client is None:
        client = SoroushClient(StringSession())
        await client.connect()

    try:
        await client.sign_in(
            phone_number=phone,
            code=code,
            phone_code_hash=code_hash,
        )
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
                    
