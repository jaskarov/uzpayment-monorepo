import base64
import binascii
import hashlib
import hmac
import json
from typing import Dict, Any, Optional


class SignatureValidator:
    @staticmethod
    def verify_basic_auth(auth_header: str, expected_user: str, expected_password: str) -> bool:
        """
        Verifies HTTP Basic Auth strictly (fail-closed, constant-time, supports ':' in password).
        """
        if not expected_user or not expected_password:
            return False
        if not isinstance(expected_user, str) or not isinstance(expected_password, str):
            return False
        if not auth_header or not isinstance(auth_header, str):
            return False

        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return False

        try:
            decoded = base64.b64decode(parts[1].encode("ascii"), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError, ValueError):
            return False

        user, sep, password = decoded.partition(":")
        if not sep:
            return False

        user_ok = hmac.compare_digest(user.encode("utf-8"), expected_user.encode("utf-8"))
        pass_ok = hmac.compare_digest(password.encode("utf-8"), expected_password.encode("utf-8"))
        return user_ok and pass_ok

    @staticmethod
    def verify_payme_auth(auth_header: str, secret_key: str, merchant_id: str = "") -> bool:
        """
        Payme sends Basic Auth: 'Basic base64(Paycom:secret_key)' or 'Basic base64(merchant_id:secret_key)'.
        Fails closed on empty secret_key, malformed header, or unexpected username.
        """
        if not secret_key or not isinstance(secret_key, str):
            return False
        if not auth_header or not isinstance(auth_header, str):
            return False

        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return False

        try:
            decoded = base64.b64decode(parts[1].encode("ascii"), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError, ValueError):
            return False

        user, sep, key = decoded.partition(":")
        if not sep:
            return False

        user_bytes = user.encode("utf-8")
        valid_user = hmac.compare_digest(user_bytes, b"Paycom") or (
            bool(merchant_id) and hmac.compare_digest(user_bytes, str(merchant_id).encode("utf-8"))
        )
        valid_key = hmac.compare_digest(key.encode("utf-8"), secret_key.encode("utf-8"))
        return valid_user and valid_key

    @staticmethod
    def generate_click_sign(
        click_trans_id: str,
        service_id: str,
        secret_key: str,
        merchant_trans_id: str,
        amount: str,
        action: str,
        sign_time: str,
        merchant_prepare_id: str = ""
    ) -> str:
        """
        Click MD5 sign calculation rule:
        Prepare (action=0): md5(click_trans_id + service_id + secret_key + merchant_trans_id + amount + action + sign_time)
        Complete (action=1): md5(click_trans_id + service_id + secret_key + merchant_trans_id + merchant_prepare_id + amount + action + sign_time)
        """
        if not secret_key or not isinstance(secret_key, str):
            raise ValueError("Click secret_key is required")

        action_str = str(action)
        if action_str == "1":
            prepare_id = "" if merchant_prepare_id is None else str(merchant_prepare_id).strip()
            if not prepare_id:
                raise ValueError("merchant_prepare_id is required for Click Complete (action=1)")
            raw = f"{click_trans_id}{service_id}{secret_key}{merchant_trans_id}{prepare_id}{amount}{action_str}{sign_time}"
        else:
            raw = f"{click_trans_id}{service_id}{secret_key}{merchant_trans_id}{amount}{action_str}{sign_time}"

        return hashlib.md5(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def verify_click_sign(
        params: Dict[str, Any],
        secret_key: str,
        expected_service_id: Optional[str] = None
    ) -> bool:
        if not secret_key or not isinstance(secret_key, str):
            return False
        if not isinstance(params, dict):
            return False

        expected_sign = str(params.get("sign_string") or "").strip().lower()
        if not expected_sign:
            return False

        service_id = "" if params.get("service_id") is None else str(params.get("service_id"))
        if expected_service_id is not None:
            if not expected_service_id or not hmac.compare_digest(
                service_id.encode("utf-8"), str(expected_service_id).encode("utf-8")
            ):
                return False

        action = "" if params.get("action") is None else str(params.get("action"))
        prepare_id = "" if params.get("merchant_prepare_id") is None else str(params.get("merchant_prepare_id")).strip()
        if action == "1" and not prepare_id:
            return False

        calculated = SignatureValidator.generate_click_sign(
            click_trans_id="" if params.get("click_trans_id") is None else str(params.get("click_trans_id")),
            service_id=service_id,
            secret_key=secret_key,
            merchant_trans_id="" if params.get("merchant_trans_id") is None else str(params.get("merchant_trans_id")),
            amount="" if params.get("amount") is None else str(params.get("amount")),
            action=action,
            sign_time="" if params.get("sign_time") is None else str(params.get("sign_time")),
            merchant_prepare_id=prepare_id
        ).lower()

        return hmac.compare_digest(expected_sign.encode("utf-8"), calculated.encode("utf-8"))

    @staticmethod
    def generate_uzum_signature(
        payload: Dict[str, Any],
        secret_key: str,
        raw_body: Optional[bytes] = None
    ) -> str:
        """Generates HMAC-SHA256 hex digest over raw_body or canonical JSON payload."""
        if not secret_key or not isinstance(secret_key, str):
            raise ValueError("Uzum secret_key is required")
        message = raw_body if raw_body is not None else json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()

    @staticmethod
    def verify_uzum_signature(
        payload: Dict[str, Any],
        signature_header: str,
        secret_key: str,
        raw_body: Optional[bytes] = None
    ) -> bool:
        """Verifies Uzum HMAC-SHA256 webhook signature strictly (fail-closed, constant-time)."""
        if not secret_key or not isinstance(secret_key, str):
            return False
        if not signature_header or not isinstance(signature_header, str):
            return False
        if raw_body is None and not isinstance(payload, dict):
            return False

        provided = signature_header.strip()
        if provided.lower().startswith("sha256="):
            provided = provided[7:].strip()
        provided = provided.lower()
        if not provided:
            return False

        expected = SignatureValidator.generate_uzum_signature(payload, secret_key, raw_body=raw_body).lower()
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
