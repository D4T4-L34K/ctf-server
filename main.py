import base64
import json
import os
import time
import secrets

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from db import connect, init_db
from crypto import aes_cbc_decrypt_from_b64, aes_cbc_encrypt_to_b64

app = FastAPI(title="CTF BookStore API")

# =========================
# CTF CONFIG
# =========================
FLAG2 = os.getenv("FLAG2", "CTF{FLAG2_A3S_CBC_D3CRYPT_M3}")
E2EE_KEY_B64 = os.getenv("E2EE_KEY_B64", "TjBCMERZX1NoMFUxRF9LbjB3c19UaDFzX0szWV8hISE=")

def get_key_bytes() -> bytes:
    key = base64.b64decode(E2EE_KEY_B64)
    if len(key) not in (16, 24, 32):
        raise ValueError("E2EE key must be 16/24/32 bytes for AES-128/192/256")
    return key

# =========================
# IV ROTATION (15 minutes)
# =========================
IV_ROTATE_SECONDS = 15 * 60
_current_iv: bytes | None = None
_iv_epoch: int = 0

def current_iv() -> bytes:
    global _current_iv, _iv_epoch
    now = int(time.time())
    epoch = now // IV_ROTATE_SECONDS
    if _current_iv is None or epoch != _iv_epoch:
        _iv_epoch = epoch
        _current_iv = secrets.token_bytes(16)  # AES block size = 16
    return _current_iv

def current_iv_b64() -> str:
    return base64.b64encode(current_iv()).decode("utf-8")

# =========================
# RESPONSE HELPERS
# =========================
def encrypt_obj_to_b64(obj: dict, key: bytes, iv: bytes) -> str:
    pt = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return aes_cbc_encrypt_to_b64(key, iv, pt)

def encrypted_response(status_code: int, obj: dict, key: bytes, iv: bytes, headers: dict):
    """
    Return: { "data": "<base64 ciphertext>" }
    The plaintext (after decrypt) is the full JSON object 'obj'.
    """
    return JSONResponse(
        status_code=status_code,
        content={"data": encrypt_obj_to_b64(obj, key, iv)},
        headers=headers,
    )

def plaintext_error(status_code: int, message: str, headers: dict):
    return JSONResponse(
        status_code=status_code,
        content={"success": False, "message": message},
        headers=headers,
    )

# =========================
# STARTUP
# =========================
@app.on_event("startup")
def _startup():
    init_db()

# =========================
# ROUTES
# =========================
@app.get("/")
def get_root():
    # Your spec: GET / is not allowed but must return IV header
    return JSONResponse(
        status_code=405,
        content={"success": False, "message": "This method is not allow"},
        headers={"X-IV-E2EE": current_iv_b64()},
    )

@app.post("/")
async def post_root(request: Request):
    # Always include current IV in response header
    expected_iv_b64 = current_iv_b64()
    resp_headers = {"X-IV-E2EE": expected_iv_b64}

    # 1) Header validation (can't encrypt error if header is missing/wrong)
    hdr = request.headers.get("X-IV-E2EE")
    if not hdr or hdr != expected_iv_b64:
        return plaintext_error(
            400,
            "The X-IV-E2EE header is not set or misconfigured. Please try again.",
            resp_headers,
        )

    # From here: we CAN encrypt the whole response (we have correct IV)
    iv = base64.b64decode(hdr)
    key = get_key_bytes()

    # 2) Read JSON body (must be encrypted wrapper: {"data": "..."} )
    try:
        body = await request.json()
    except Exception:
        return encrypted_response(
            400,
            {"success": False, "message": "Bad request, pls encrypt the body before sending"},
            key, iv, resp_headers
        )

    if "data" not in body or not isinstance(body["data"], str):
        return encrypted_response(
            400,
            {"success": False, "message": "The request is not encrypted. Please encrypt the request before sending."},
            key, iv, resp_headers
        )

    # 3) Decrypt payload
    try:
        plaintext = aes_cbc_decrypt_from_b64(key, iv, body["data"]).decode("utf-8")
        payload = json.loads(plaintext)
    except Exception:
        return encrypted_response(
            400,
            {"success": False, "message": "Bad request, pls encrypt the body before sending"},
            key, iv, resp_headers
        )

    action = payload.get("action")
    book = payload.get("book", "")

    if action not in ("search", "register", "borrow", "handshake"):
        return encrypted_response(
            400,
            {"success": False, "message": "Unknown action"},
            key, iv, resp_headers
        )

    # Optional: explicit handshake to teach players
    if action == "handshake":
        return encrypted_response(
            200,
            {"success": True, "message": "Access granted", "result": {"flag2": FLAG2, "note": "decrypt me"}},
            key, iv, resp_headers
        )

    # 4) DB operations (safe parameterized SQL)
    conn = connect()
    cur = conn.cursor()

    try:
        if action == "search":
            # Vulnerable to SQL injection - string formatting instead of parameterized query
            cur.execute(
                f"SELECT id, title, available FROM books WHERE title LIKE '%{book}%'"
            )
            rows = [dict(r) for r in cur.fetchall()]

            result = {"books": rows, "flag2": FLAG2}

            return encrypted_response(
                200,
                {"success": True, "message": "Access granted", "result": result},
                key, iv, resp_headers
            )

        if action == "register":
            if not str(book).strip():
                return encrypted_response(
                    400,
                    {"success": False, "message": "book required"},
                    key, iv, resp_headers
                )

            cur.execute("INSERT INTO books(title, available) VALUES (?, 1)", (book.strip(),))
            conn.commit()

            return encrypted_response(
                200,
                {"success": True, "message": "Access granted", "result": {"registered": book.strip(), "flag2": FLAG2}},
                key, iv, resp_headers
            )

        if action == "borrow":
            cur.execute(
                "SELECT id, title, available FROM books WHERE title LIKE ? LIMIT 1",
                (f"%{book}%",),
            )
            row = cur.fetchone()
            if not row:
                return encrypted_response(
                    404,
                    {"success": False, "message": "Book not found"},
                    key, iv, resp_headers
                )
            if row["available"] == 0:
                return encrypted_response(
                    409,
                    {"success": False, "message": "Book already borrowed"},
                    key, iv, resp_headers
                )

            cur.execute("UPDATE books SET available=0 WHERE id=?", (row["id"],))
            conn.commit()

            return encrypted_response(
                200,
                {"success": True, "message": "Access granted", "result": {"borrowed": dict(row), "flag2": FLAG2}},
                key, iv, resp_headers
            )

        # Should never reach
        return encrypted_response(
            400,
            {"success": False, "message": "Unknown action"},
            key, iv, resp_headers
        )

    finally:
        conn.close()
