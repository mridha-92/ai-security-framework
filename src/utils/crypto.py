import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


class CryptoUtils:
    @staticmethod
    def generate_salt(length: int = 32) -> str:
        return secrets.token_hex(length)

    @staticmethod
    def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
        salt = salt or CryptoUtils.generate_salt()
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
        return key.hex(), salt

    @staticmethod
    def verify_password(password: str, stored_hash: str, salt: str) -> bool:
        key, _ = CryptoUtils.hash_password(password, salt)
        return hmac.compare_digest(key, stored_hash)

    @staticmethod
    def hash_data(data: str, algorithm: str = "sha256") -> str:
        h = hashlib.new(algorithm)
        h.update(data.encode())
        return h.hexdigest()

    @staticmethod
    def hmac_sign(data: str, key: str) -> str:
        return hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def hmac_verify(data: str, key: str, signature: str) -> bool:
        expected = CryptoUtils.hmac_sign(data, key)
        return hmac.compare_digest(expected, signature)

    @staticmethod
    def generate_api_key() -> str:
        return f"ask_{secrets.token_urlsafe(32)}"

    @staticmethod
    def generate_token(length: int = 32) -> str:
        return secrets.token_urlsafe(length)

    @staticmethod
    def encrypt_data(data: str, key: Optional[bytes] = None) -> Optional[bytes]:
        if not HAS_CRYPTOGRAPHY:
            logger.warning("cryptography not available, using basic encoding")
            return base64.b64encode(data.encode())
        try:
            key = key or Fernet.generate_key()
            f = Fernet(key)
            return f.encrypt(data.encode())
        except Exception as e:
            logger.error(f"Encryption failed: {e}")
            return None

    @staticmethod
    def decrypt_data(encrypted: bytes, key: bytes) -> Optional[str]:
        if not HAS_CRYPTOGRAPHY:
            try:
                return base64.b64decode(encrypted).decode()
            except Exception:
                return None
        try:
            f = Fernet(key)
            return f.decrypt(encrypted).decode()
        except Exception as e:
            logger.error(f"Decryption failed: {e}")
            return None

    @staticmethod
    def encode_jwt_payload(payload: Dict[str, Any], secret: str, algorithm: str = "HS256") -> str:
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": algorithm, "typ": "JWT"}).encode()
        ).rstrip(b"=").decode()
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).rstrip(b"=").decode()
        signature = hmac.new(
            secret.encode(),
            f"{header}.{payload_b64}".encode(),
            hashlib.sha256
        ).digest()
        sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
        return f"{header}.{payload_b64}.{sig_b64}"

    @staticmethod
    def decode_jwt(token: str) -> Optional[Dict[str, Any]]:
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(payload_b64))
        except Exception:
            return None
