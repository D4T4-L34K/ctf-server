# test_client.py
# Conda: pip install requests cryptography
#
# This client matches the "encrypt the whole response" server behavior:
# - GET / to fetch X-IV-E2EE (base64 IV)
# - POST / with header X-IV-E2EE and JSON body {"data": "<b64 ciphertext>"}
# - Server responds with JSON {"data": "<b64 ciphertext>"} (encrypted response)
# - Client decrypts and prints plaintext JSON

import base64
import json
import sys
import requests

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

BASE = "http://localhost:8000"

# Must match server E2EE_KEY_B64 (and your Android hardcoded key)
E2EE_KEY_B64 = "TjBCMERZX1NoMFUxRF9LbjB3c19UaDFzX0szWV8hISE="

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s)

def aes_cbc_encrypt_to_b64(key: bytes, iv: bytes, plaintext: bytes) -> str:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    return b64e(ct)

def aes_cbc_decrypt_from_b64(key: bytes, iv: bytes, ciphertext_b64: str) -> bytes:
    ct = b64d(ciphertext_b64)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    pt = unpadder.update(padded) + unpadder.finalize()
    return pt

def get_iv(base_url: str) -> str:
    r = requests.get(base_url + "/")
    iv_b64 = r.headers.get("X-IV-E2EE")
    if not iv_b64:
        print("ERROR: Missing X-IV-E2EE header from GET /")
        print("Status:", r.status_code)
        print("Body:", r.text)
        sys.exit(1)
    return iv_b64

def post_encrypted(base_url: str, iv_b64: str, payload_obj: dict) -> requests.Response:
    key = b64d(E2EE_KEY_B64)
    iv = b64d(iv_b64)

    plaintext = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    ct_b64 = aes_cbc_encrypt_to_b64(key, iv, plaintext)

    return requests.post(
        base_url + "/",
        headers={"X-IV-E2EE": iv_b64},
        json={"data": ct_b64},
        timeout=15,
    )

def decrypt_response(iv_b64: str, resp: requests.Response) -> dict:
    key = b64d(E2EE_KEY_B64)
    iv = b64d(iv_b64)

    # If header was missing/wrong, server may return plaintext error (per your server logic)
    try:
        body = resp.json()
    except Exception:
        return {"_raw": resp.text, "_note": "Non-JSON response"}

    if "data" not in body:
        # plaintext (unencrypted) JSON error response
        return {"_plaintext_json": body}

    pt = aes_cbc_decrypt_from_b64(key, iv, body["data"]).decode("utf-8")
    return json.loads(pt)

def run(action: str, book: str):
    print("BASE:", BASE)
    iv_b64 = get_iv(BASE)
    print("IV (b64):", iv_b64)

    payload = {"action": action, "book": book}
    resp = post_encrypted(BASE, iv_b64, payload)

    print("HTTP:", resp.status_code)
    # server always includes latest X-IV-E2EE in response headers
    print("Resp X-IV-E2EE:", resp.headers.get("X-IV-E2EE"))

    plain = decrypt_response(iv_b64, resp)
    print("Decrypted response JSON:")
    print(json.dumps(plain, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    # Examples:
    #   python test_client.py search Kotlin
    #   python test_client.py search "' OR 1=1 --"
    action = sys.argv[1] if len(sys.argv) > 1 else "search"
    book = sys.argv[2] if len(sys.argv) > 2 else "Kotlin"
    run(action, book)
