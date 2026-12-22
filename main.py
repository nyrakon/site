from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse
import base64
import datetime
import hashlib
import hmac
import ipaddress
import os
import secrets
import subprocess
import tempfile
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from dotenv import dotenv_values
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import orjson


BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
DATA_ROOT = (ROOT_DIR / "data").resolve()
FORBIDDEN_KEYS = {"__proto__", "constructor", "prototype"}

STABLE_METADATA_HEADERS = {
    "user-agent",
    "accept-language",
    "dnt",
}

CHALLENGE_TTL_SEC = 60
PAIR_TTL_SEC = 300
PROOF_SKEW_SEC = 60
MAX_AUDIT_EVENTS = 50


def load_settings() -> dict:
    env_file = ROOT_DIR / ".env"
    file_vals = dotenv_values(env_file) if env_file.exists() else {}
    merged = {k: v for k, v in file_vals.items() if v is not None}
    for k, v in os.environ.items():
        merged[k] = v
    return merged


def parse_positive_int(raw: Optional[str], fallback: int) -> int:
    try:
        val = int(str(raw))
        return val if val > 0 else fallback
    except (TypeError, ValueError):
        return fallback


def parse_float(raw: Optional[str], fallback: float) -> float:
    try:
        return float(str(raw))
    except (TypeError, ValueError):
        return fallback


def resolve_data_file(raw_path: Optional[str], default_name: str) -> Path:
    candidate = (
        (ROOT_DIR / raw_path.strip()).resolve()
        if raw_path and raw_path.strip()
        else (DATA_ROOT / default_name).resolve()
    )
    if DATA_ROOT not in candidate.parents:
        raise ValueError(f"Configured data path must reside inside {DATA_ROOT}")
    return candidate


def get_version() -> str:
    try:
        out = subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0"],
            cwd=ROOT_DIR,
            stderr=subprocess.DEVNULL,
        )
        return out.decode("utf-8").strip() or "0.2.0-aces2"
    except Exception:
        return "0.2.0-aces2"


settings = load_settings()
SESSION_EXPIRY = parse_positive_int(settings.get("session_token_expiry"), 86400)
RATELIMIT_EXPIRY = parse_positive_int(settings.get("ratelimit_expiry"), 900)
RATELIMIT_MAX_ATTEMPTS = parse_positive_int(settings.get("ratelimit_max_attempts"), 8)
RATELIMIT_MAX_RESETS = parse_positive_int(settings.get("ratelimit_max_resets"), 3)
DEVICE_LIMIT = parse_positive_int(settings.get("device_limit"), 10)
METADATA_THRESHOLD = parse_float(settings.get("metadata_threshold"), 0.25)
DEVELOPMENT = settings.get("ENVIRONMENT", "dev") == "dev"
TRUST_PROXY = settings.get("TRUST_PROXY", "true").lower() != "false"
ALLOW_DUPLICATE_IPS = settings.get("allow_duplicate_ips", "false").lower() == "true"
ALLOWED_ORIGINS = {
    o.strip() for o in str(settings.get("ALLOWED_ORIGINS", "")).split(",") if o.strip()
}

DATA_ROOT.mkdir(parents=True, exist_ok=True)
DB_PATH = resolve_data_file(settings.get("dbloc"), "db.json")
REG_IP_PATH = resolve_data_file(settings.get("regiploc"), "registered_ips.txt")

VERSION = get_version()
app = FastAPI(title="NyrakonAPI", version=VERSION)

if ALLOWED_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=sorted(ALLOWED_ORIGINS),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With", "X-ACES-Proof"],
    )


def devprint(*args, **kwargs):
    if DEVELOPMENT:
        print("[ACES]", *args, **kwargs)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def b64u_decode(data: str) -> bytes:
    clean = data.strip()
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.urlsafe_b64decode(clean + pad)


def format_ip_prefix(raw_ip: str) -> str:
    if not raw_ip:
        return "unknown"
    clean = raw_ip.replace("::ffff:", "").strip()
    try:
        ip = ipaddress.ip_address(clean)
        net = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)
        return str(net)
    except ValueError:
        return "unknown"


def sanitize_label(raw: Optional[str], fallback: str = "Browser device") -> str:
    if not isinstance(raw, str):
        return fallback
    trimmed = raw.strip()[:64]
    return trimmed or fallback


def generate_pairing_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    chars = [secrets.choice(alphabet) for _ in range(8)]
    return f"{''.join(chars[:4])}-{''.join(chars[4:])}"


def normalize_question_key(question: str) -> str:
    return " ".join(question.strip().lower().split())


def hash_answer(answer: str) -> str:
    normalized = answer.strip().lower().encode("utf-8")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(normalized, salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{derived.hex()}"


def verify_answer(answer: str, stored_hash: str) -> bool:
    if not isinstance(answer, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split(":")
    if len(parts) != 2:
        return False
    try:
        salt = bytes.fromhex(parts[0])
        expected = bytes.fromhex(parts[1])
    except ValueError:
        return False
    normalized = answer.strip().lower().encode("utf-8")
    actual = hashlib.scrypt(normalized, salt=salt, n=16384, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


def validate_security_questions(raw: Optional[dict]) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("security_questions must be an object mapping questions to answers")
    if len(raw) > 10:
        raise ValueError("At most 10 security questions are allowed")
    cleaned: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str) or k in FORBIDDEN_KEYS:
            raise ValueError("Invalid security question or answer")
        norm_q = normalize_question_key(k)
        trimmed_a = v.strip()
        if not (1 <= len(norm_q) <= 200) or not (1 <= len(trimmed_a) <= 200):
            raise ValueError("Security questions and answers must be between 1 and 200 characters")
        cleaned[norm_q] = trimmed_a
    return cleaned


def validate_preferences(raw: Optional[dict], base: Optional[dict] = None) -> dict[str, bool]:
    prefs = {"allow_other_ips": True} if base is None else dict(base)
    if raw is None:
        return prefs
    if not isinstance(raw, dict):
        raise ValueError("preferences must be an object")
    if "allow_other_ips" in raw:
        if not isinstance(raw["allow_other_ips"], bool):
            raise ValueError("allow_other_ips must be a boolean")
        prefs["allow_other_ips"] = raw["allow_other_ips"]
    return prefs


def import_ec_public_key_pem(raw_key: Optional[str]) -> Optional[str]:
    if not isinstance(raw_key, str) or not raw_key.strip():
        return None
    trimmed = raw_key.strip()
    try:
        if "BEGIN PUBLIC KEY" in trimmed:
            pub = serialization.load_pem_public_key(trimmed.encode("utf-8"))
        else:
            pub = serialization.load_der_public_key(base64.b64decode(trimmed, validate=True))
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            return None
        return pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
    except Exception:
        return None


def verify_ec_signature(pub_pem: str, message: str, sig_b64u: str) -> bool:
    if not pub_pem or not message or not sig_b64u:
        return False
    try:
        sig_raw = b64u_decode(sig_b64u)
        if not sig_raw:
            return False
        pub = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False
        # WebCrypto ECDSA P-256 emits raw 64-byte IEEE P1363 signatures (r || s)
        if len(sig_raw) == 64:
            r = int.from_bytes(sig_raw[:32], "big")
            s = int.from_bytes(sig_raw[32:], "big")
            der_sig = utils.encode_dss_signature(r, s)
        else:
            der_sig = sig_raw
        pub.verify(der_sig, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def get_client_ip(req: Request) -> str:
    if TRUST_PROXY:
        forwarded = req.headers.get("x-forwarded-for", "")
        if forwarded.strip():
            return forwarded.split(",")[0].strip()
    return req.client.host if req.client else "unknown"


def calc_metadata_string(req: Request) -> str:
    pairs = []
    for key, value in req.headers.items():
        key_lower = key.lower()
        if key_lower not in STABLE_METADATA_HEADERS:
            continue
        pairs.append(f"{key_lower}:{value.strip().lower()}")
    pairs.sort()
    return "|".join(pairs)


def parse_metadata_map(meta_str: str) -> dict[str, str]:
    result: dict[str, str] = {}
    if not meta_str:
        return result
    for entry in meta_str.split("|"):
        if ":" not in entry:
            continue
        k, v = entry.split(":", 1)
        if k and k not in FORBIDDEN_KEYS and k in STABLE_METADATA_HEADERS:
            result[k] = v
    return result


def calc_metadata_distance(meta_a: str, meta_b: str) -> float:
    map_a = parse_metadata_map(meta_a)
    map_b = parse_metadata_map(meta_b)
    keys = set(map_a.keys()) | set(map_b.keys())
    if not keys:
        return 0.0
    mismatches = 0
    total_weight = 0
    for k in keys:
        weight = 3 if k == "user-agent" else 1
        total_weight += weight
        if map_a.get(k) != map_b.get(k):
            mismatches += weight
    return 0.0 if total_weight == 0 else mismatches / total_weight


def generate_recovery_keypair() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem


def verify_recovery_signature(pub_pem: str, account_id: str, sig_b64: str) -> bool:
    if not pub_pem or not account_id or not sig_b64:
        return False
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
        pub_key = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        pub_key.verify(
            sig_bytes,
            account_id.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception as exc:
        devprint("Recovery signature verification failed:", exc)
        return False


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def is_origin_allowed(req: Request) -> bool:
    origin = req.headers.get("origin")
    if not origin:
        return True
    if origin in ALLOWED_ORIGINS:
        return True
    host = req.headers.get("x-forwarded-host") or req.headers.get("host") or ""
    host = host.split(",")[0].strip()
    if not host:
        return False
    return urlparse(origin).netloc == host


def check_csrf(req: Request) -> Optional[JSONResponse]:
    if req.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None
    origin = req.headers.get("origin")
    if origin and not is_origin_allowed(req):
        return make_error("csrf_denied", 403, "Cross-origin request denied.")
    if not origin and "session=" in req.headers.get("cookie", ""):
        if not req.headers.get("x-requested-with"):
            return make_error("csrf_denied", 403, "Missing X-Requested-With header.")
    return None


def set_session_cookie(res: Response, token: str) -> None:
    res.set_cookie(
        key="session",
        value=token,
        max_age=SESSION_EXPIRY,
        expires=SESSION_EXPIRY,
        path="/",
        httponly=True,
        secure=True,
        samesite="none",
    )


def clear_session_cookie(res: Response) -> None:
    res.set_cookie(
        key="session",
        value="",
        max_age=0,
        expires=0,
        path="/",
        httponly=True,
        secure=True,
        samesite="none",
    )


def make_error(code: str, status_code: int, message: str, clear_cookie: bool = False) -> JSONResponse:
    res = JSONResponse(
        status_code=status_code,
        content={"ok": False, "code": code, "error": message},
    )
    if clear_cookie:
        clear_session_cookie(res)
    return res


@dataclass
class DeviceKey:
    device_id: str
    public_key_pem: str
    label: str
    created_at: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    last_used_at: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    def sanitize(self) -> dict:
        return {
            "device_id": self.device_id,
            "label": self.label,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }


@dataclass
class Session:
    session_id: str
    token_hash: str
    originip: str
    metadata: str
    trusted: bool = False
    primary_session: bool = False
    auth_method: str = "legacy"
    device_id: Optional[str] = None
    created_at: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    def is_expired(self) -> bool:
        try:
            created = datetime.datetime.fromisoformat(self.created_at)
            if created.tzinfo is None:
                created = created.replace(tzinfo=datetime.timezone.utc)
            elapsed = (datetime.datetime.now(datetime.timezone.utc) - created).total_seconds()
            return elapsed >= SESSION_EXPIRY
        except ValueError:
            return True

    def sanitize(self) -> dict:
        return {
            "session_id": self.session_id,
            "originip": format_ip_prefix(self.originip),
            "trusted": self.trusted,
            "primary_session": self.primary_session,
            "auth_method": self.auth_method,
            "device_id": self.device_id,
            "created_at": self.created_at,
        }


@dataclass
class Account:
    access_code: str
    registrating_ip: str
    src_metadata: str
    sessions: List[Session] = field(default_factory=list)
    devices: List[DeviceKey] = field(default_factory=list)
    passkeys: List[dict] = field(default_factory=list)
    audit_log: List[dict] = field(default_factory=list)
    created_at: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    preferences: Dict[str, bool] = field(default_factory=lambda: {"allow_other_ips": True})
    security_questions: Dict[str, str] = field(default_factory=dict)
    recovery_key_pub: str = ""
    locked: bool = False

    def add_audit(self, event: str, req: Request, session_id: Optional[str] = None, detail: str = "") -> None:
        self.audit_log.insert(
            0,
            {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "event": event,
                "session_id": session_id[:12] if session_id else None,
                "ip_prefix": format_ip_prefix(get_client_ip(req)),
                "detail": str(detail or "")[:120],
            },
        )
        if len(self.audit_log) > MAX_AUDIT_EVENTS:
            del self.audit_log[MAX_AUDIT_EVENTS:]

    def register_device(self, public_key_pem: str, label: str) -> DeviceKey:
        dev = DeviceKey(
            device_id=secrets.token_urlsafe(16),
            public_key_pem=public_key_pem,
            label=sanitize_label(label),
        )
        self.devices.append(dev)
        device_index[dev.device_id] = (self.access_code, dev)
        return dev

    def new_session(
        self,
        req: Request,
        trusted: bool = False,
        primary_session: bool = False,
        auth_method: str = "legacy",
        device_id: Optional[str] = None,
    ) -> tuple[str, Session]:
        raw_token = secrets.token_urlsafe(48)
        sess = Session(
            session_id=str(uuid.uuid4()),
            token_hash=sha256_hex(raw_token),
            originip=get_client_ip(req),
            metadata=calc_metadata_string(req),
            trusted=trusted,
            primary_session=primary_session,
            auth_method=auth_method,
            device_id=device_id,
        )
        self.sessions.append(sess)
        active_sessions[sess.token_hash] = (self.access_code, sess)
        return raw_token, sess

    def remove_session(self, sess: Session) -> None:
        active_sessions.pop(sess.token_hash, None)
        if sess in self.sessions:
            self.sessions.remove(sess)

    def clear_sessions(self) -> None:
        for sess in self.sessions:
            active_sessions.pop(sess.token_hash, None)
        self.sessions.clear()

    def rotate_recovery_key(self) -> str:
        priv_pem, pub_pem = generate_recovery_keypair()
        self.recovery_key_pub = pub_pem
        return priv_pem


db: Dict[str, Account] = {}
active_sessions: Dict[str, tuple[str, Session]] = {}
device_index: Dict[str, tuple[str, DeviceKey]] = {}
already_registered_ips: set[str] = set()
rate_limit: Dict[str, dict] = {}
account_backoffs: Dict[str, dict] = {}
challenges: Dict[str, dict] = {}
pairing_requests: Dict[str, dict] = {}
used_proof_nonces: Dict[str, float] = {}


def prune_ephemeral() -> None:
    now = time.time()
    for k in [k for k, v in challenges.items() if v["expires_at"] <= now]:
        challenges.pop(k, None)
    for k in [k for k, v in pairing_requests.items() if v["expires_at"] <= now]:
        pairing_requests.pop(k, None)
    for k in [k for k, exp in used_proof_nonces.items() if exp <= now]:
        used_proof_nonces.pop(k, None)
    if len(challenges) > 50_000:
        challenges.clear()
    if len(pairing_requests) > 10_000:
        pairing_requests.clear()
    if len(used_proof_nonces) > 100_000:
        used_proof_nonces.clear()


def load_data() -> None:
    if DB_PATH.exists():
        try:
            raw = orjson.loads(DB_PATH.read_bytes())
            if isinstance(raw, dict):
                for acc_id, acc_data in raw.items():
                    if not isinstance(acc_data, dict) or acc_id in FORBIDDEN_KEYS:
                        continue
                    valid_sessions: List[Session] = []
                    for s_data in acc_data.get("sessions", []):
                        if not isinstance(s_data, dict):
                            continue
                        if "token_hash" not in s_data or "session_id" not in s_data:
                            continue
                        sess = Session(
                            session_id=str(s_data["session_id"]),
                            token_hash=str(s_data["token_hash"]),
                            originip=str(s_data.get("originip", "")),
                            metadata=str(s_data.get("metadata", "")),
                            trusted=bool(s_data.get("trusted", False)),
                            primary_session=bool(s_data.get("primary_session", False)),
                            auth_method=str(s_data.get("auth_method", "legacy")),
                            device_id=s_data.get("device_id"),
                            created_at=str(s_data.get("created_at", "")),
                        )
                        if not sess.is_expired():
                            valid_sessions.append(sess)

                    devices: List[DeviceKey] = []
                    for d_data in acc_data.get("devices", []):
                        if not isinstance(d_data, dict):
                            continue
                        if d_data.get("device_id") and d_data.get("public_key_pem"):
                            devices.append(
                                DeviceKey(
                                    device_id=str(d_data["device_id"]),
                                    public_key_pem=str(d_data["public_key_pem"]),
                                    label=sanitize_label(d_data.get("label")),
                                    created_at=str(d_data.get("created_at", "")),
                                    last_used_at=str(d_data.get("last_used_at", "")),
                                )
                            )

                    passkeys = [
                        p
                        for p in acc_data.get("passkeys", [])
                        if isinstance(p, dict) and p.get("credential_id") and p.get("public_key_pem")
                    ]
                    audit_log = (
                        acc_data.get("audit_log", [])[:MAX_AUDIT_EVENTS]
                        if isinstance(acc_data.get("audit_log"), list)
                        else []
                    )

                    default_allow = len(devices) > 0 or len(passkeys) > 0
                    acc = Account(
                        access_code=acc_id,
                        registrating_ip=str(acc_data.get("registrating_ip", "")),
                        src_metadata=str(acc_data.get("src_metadata", "")),
                        sessions=valid_sessions,
                        devices=devices,
                        passkeys=passkeys,
                        audit_log=audit_log,
                        created_at=str(
                            acc_data.get(
                                "created_at",
                                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            )
                        ),
                        preferences=validate_preferences(
                            acc_data.get("preferences"), {"allow_other_ips": default_allow}
                        ),
                        security_questions=acc_data.get("security_questions", {})
                        if isinstance(acc_data.get("security_questions"), dict)
                        else {},
                        recovery_key_pub=str(acc_data.get("recovery_key_pub", "")),
                        locked=bool(acc_data.get("locked", False)),
                    )
                    db[acc_id] = acc
                    for sess in valid_sessions:
                        active_sessions[sess.token_hash] = (acc_id, sess)
                    for dev in devices:
                        device_index[dev.device_id] = (acc_id, dev)
        except Exception as exc:
            devprint("Failed to load database, starting fresh:", exc)

    if REG_IP_PATH.exists():
        for line in REG_IP_PATH.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped:
                already_registered_ips.add(stripped)


def save_data() -> None:
    serialized = {k: asdict(v) for k, v in db.items()}
    atomic_write(DB_PATH, orjson.dumps(serialized, option=orjson.OPT_INDENT_2))
    atomic_write(REG_IP_PATH, "\n".join(sorted(already_registered_ips)).encode("utf-8"))


def get_rate_entry(ip: str) -> dict:
    if len(rate_limit) > 100_000:
        rate_limit.clear()
    entry = rate_limit.get(ip)
    if entry is None:
        entry = {"amount": 0, "time": time.time(), "resets": 0}
        rate_limit[ip] = entry
    return entry


def is_rate_limited(ip: str) -> bool:
    entry = get_rate_entry(ip)
    if entry["amount"] < RATELIMIT_MAX_ATTEMPTS:
        return False
    elapsed = time.time() - entry["time"]
    if entry["resets"] < RATELIMIT_MAX_RESETS and elapsed >= RATELIMIT_EXPIRY:
        entry["amount"] = 0
        entry["time"] = time.time()
        entry["resets"] += 1
        return False
    return True


def is_account_backed_off(account_id: Optional[str]) -> bool:
    if not account_id:
        return False
    entry = account_backoffs.get(account_id)
    if not entry or entry["amount"] < 4:
        return False
    wait_sec = min(900, 2 * (2 ** (entry["amount"] - 4)))
    return (time.time() - entry["time"]) < wait_sec


def record_failure(ip: str, account_id: Optional[str] = None) -> None:
    entry = get_rate_entry(ip)
    entry["amount"] += 1
    entry["time"] = time.time()
    if account_id:
        if len(account_backoffs) > 100_000:
            account_backoffs.clear()
        acc_entry = account_backoffs.get(account_id, {"amount": 0, "time": time.time()})
        acc_entry["amount"] += 1
        acc_entry["time"] = time.time()
        account_backoffs[account_id] = acc_entry


def record_success(ip: str, account_id: Optional[str] = None) -> None:
    entry = get_rate_entry(ip)
    entry["amount"] = 0
    entry["time"] = time.time()
    if account_id:
        account_backoffs.pop(account_id, None)


def resolve_authenticated_session(req: Request) -> tuple[Optional[Account], Optional[Session], Optional[str]]:
    raw_token = req.cookies.get("session", "")
    if not raw_token:
        return None, None, "unauth"
    token_hash = sha256_hex(raw_token)
    entry = active_sessions.get(token_hash)
    if entry is None:
        return None, None, "unauth"
    acc_id, sess = entry
    acc = db.get(acc_id)
    if acc is None:
        active_sessions.pop(token_hash, None)
        return None, None, "unauth"
    if sess.is_expired():
        acc.remove_session(sess)
        save_data()
        return None, None, "session_expired"
    return acc, sess, None


def verify_device_proof_header(req: Request, acc: Account, sess: Session) -> bool:
    if not sess.device_id:
        return True
    dev = next((d for d in acc.devices if d.device_id == sess.device_id), None)
    if dev is None:
        return False
    raw_proof = req.headers.get("x-aces-proof", "").strip()
    if not raw_proof:
        return False
    try:
        parsed = orjson.loads(b64u_decode(raw_proof))
        ts = parsed.get("ts")
        nonce = parsed.get("nonce")
        sig = parsed.get("sig")
    except Exception:
        return False
    if not isinstance(ts, (int, float)) or not isinstance(nonce, str) or not isinstance(sig, str):
        return False
    if not (16 <= len(nonce) <= 128):
        return False
    if abs(time.time() * 1000 - ts) > PROOF_SKEW_SEC * 1000:
        return False

    prune_ephemeral()
    nonce_key = f"{sess.device_id}:{nonce}"
    if nonce_key in used_proof_nonces:
        return False

    canonical = f"{req.method.upper()}|{req.url.path}|{ts}|{nonce}"
    if not verify_ec_signature(dev.public_key_pem, canonical, sig):
        return False

    used_proof_nonces[nonce_key] = time.time() + PROOF_SKEW_SEC * 2
    dev.last_used_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return True


@app.middleware("http")
async def aces_middleware(req: Request, call_next):
    if req.url.path.startswith("/secure"):
        csrf_err = check_csrf(req)
        if csrf_err is not None:
            return csrf_err

        src_ip = get_client_ip(req)
        if is_rate_limited(src_ip):
            return make_error("limit", 429, "Too many attempts. Please try again later.")

        acc, sess, err = resolve_authenticated_session(req)
        if err == "session_expired":
            record_failure(src_ip)
            return make_error(
                "session_expired",
                401,
                "Your session has expired. Please sign in again.",
                clear_cookie=True,
            )
        if err is not None or acc is None or sess is None:
            record_failure(src_ip)
            return make_error("unauth", 401, "Authentication required.", clear_cookie=True)

        if acc.locked:
            return make_error("badrecovery", 403, "Account is currently locked.", clear_cookie=True)

        if sess.device_id:
            if not verify_device_proof_header(req, acc, sess):
                record_failure(src_ip, acc.access_code)
                return make_error("proof_required", 401, "Valid device key proof required.")
        elif sess.auth_method != "passkey":
            if not acc.preferences.get("allow_other_ips", False) and sess.originip != src_ip:
                record_failure(src_ip, acc.access_code)
                return make_error("unauth", 401, "Authentication required.", clear_cookie=True)
            score = calc_metadata_distance(calc_metadata_string(req), sess.metadata)
            if score > METADATA_THRESHOLD:
                record_failure(src_ip, acc.access_code)
                return make_error("using_other_token", 401, "Authentication required.", clear_cookie=True)

        if not sess.trusted:
            return make_error("untrusted", 401, "This session has not been trusted yet.")

        parts = [p for p in req.url.path.split("/") if p]
        if len(parts) >= 2 and parts[1] != acc.access_code:
            acc.clear_sessions()
            acc.add_audit("cross_account_blocked", req, sess.session_id)
            save_data()
            record_failure(src_ip, acc.access_code)
            return make_error("using_other_token", 401, "Authentication required.", clear_cookie=True)

        record_success(src_ip, acc.access_code)
        req.state.account = acc
        req.state.session = sess

    return await call_next(req)


class RegisterPayload(BaseModel):
    security_questions: Optional[dict[str, str]] = None
    preferences: Optional[dict[str, bool]] = None
    device_public_key: Optional[str] = None
    device_label: Optional[str] = None


class DeviceChallengePayload(BaseModel):
    device_id: Optional[str] = None


class DeviceVerifyPayload(BaseModel):
    challenge_id: str
    device_id: str
    signature: str


class PairStartPayload(BaseModel):
    device_public_key: str
    device_label: Optional[str] = None


class ApprovePairPayload(BaseModel):
    code: str


class AddDevicePayload(BaseModel):
    device_public_key: str
    device_label: Optional[str] = None


class RemoveDevicePayload(BaseModel):
    device_id: str


class LoginPayload(BaseModel):
    account_id: str
    security_questions: Optional[dict[str, str]] = None


class RecoveryPayload(BaseModel):
    id: str
    signature: str
    new_device_public_key: Optional[str] = None
    new_device_label: Optional[str] = None


class TrustSessionPayload(BaseModel):
    session_id: str
    make_primary: bool = False


class RemoveSessionPayload(BaseModel):
    session_id: str


class PreferencesPayload(BaseModel):
    allow_other_ips: bool


class SecurityQuestionsPayload(BaseModel):
    security_questions: dict[str, str] = Field(default_factory=dict)


@app.get("/")
@app.get("/index.html")
def root():
    return {"STATUS": "OK", "VERSION": VERSION, "ACES_VERSION": "2.0"}


@app.get("/session_status")
def session_status(req: Request):
    acc, sess, err = resolve_authenticated_session(req)
    if err is not None or acc is None or sess is None:
        return {"authenticated": False}
    return {
        "authenticated": True,
        "account_id": acc.access_code,
        "session_id": sess.session_id,
        "trusted": sess.trusted,
        "primary_session": sess.primary_session,
        "auth_method": sess.auth_method,
        "device_id": sess.device_id,
        "device_bound": bool(sess.device_id),
        "locked": acc.locked,
    }


@app.post("/register_secure")
def registration(req: Request, payload: Optional[RegisterPayload] = None):
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    raw_dev_key = payload.device_public_key if payload else None
    has_device_key = bool(isinstance(raw_dev_key, str) and raw_dev_key.strip())

    if not ALLOW_DUPLICATE_IPS and not has_device_key and src_ip in already_registered_ips:
        record_failure(src_ip)
        return make_error(
            "too_many_registrations",
            406,
            "An account has already been registered from this IP.",
        )

    dev_pem = None
    if has_device_key:
        dev_pem = import_ec_public_key_pem(raw_dev_key)
        if not dev_pem:
            return make_error(
                "invalid_input",
                400,
                "device_public_key must be a valid ECDSA P-256 SPKI public key.",
            )

    try:
        clean_sq = validate_security_questions(payload.security_questions if payload else None)
        clean_prefs = validate_preferences(
            payload.preferences if payload else None,
            {"allow_other_ips": has_device_key},
        )
    except ValueError as exc:
        return make_error("invalid_input", 400, str(exc))

    hashed_sq = {q: hash_answer(a) for q, a in clean_sq.items()}
    new_acc = Account(
        access_code=secrets.token_urlsafe(32),
        registrating_ip=src_ip,
        src_metadata=calc_metadata_string(req),
        preferences=clean_prefs,
        security_questions=hashed_sq,
    )
    enrolled_dev = (
        new_acc.register_device(dev_pem, payload.device_label if payload else None)
        if dev_pem
        else None
    )
    priv_pem = new_acc.rotate_recovery_key()
    raw_token, sess = new_acc.new_session(
        req,
        trusted=True,
        primary_session=True,
        auth_method="device_key" if enrolled_dev else "legacy",
        device_id=enrolled_dev.device_id if enrolled_dev else None,
    )
    new_acc.add_audit(
        "account_registered",
        req,
        sess.session_id,
        f"Enrolled device: {enrolled_dev.label}" if enrolled_dev else "Legacy signup",
    )

    db[new_acc.access_code] = new_acc
    already_registered_ips.add(src_ip)
    save_data()
    record_success(src_ip, new_acc.access_code)

    res = JSONResponse(
        status_code=201,
        content={
            "id": new_acc.access_code,
            "recovery_secret": priv_pem,
            "device_id": enrolled_dev.device_id if enrolled_dev else None,
            "session_id": sess.session_id,
            "trusted": sess.trusted,
            "primary_session": sess.primary_session,
            "auth_method": sess.auth_method,
        },
    )
    set_session_cookie(res, raw_token)
    return res


@app.post("/device/challenge")
def device_challenge(req: Request, payload: Optional[DeviceChallengePayload] = None):
    prune_ephemeral()
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    dev_id = (payload.device_id or "").strip() if payload else ""
    entry = device_index.get(dev_id) if dev_id else None
    if entry and is_account_backed_off(entry[0]):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    challenge_id = secrets.token_urlsafe(18)
    challenge = secrets.token_urlsafe(32)
    challenges[challenge_id] = {
        "type": "device_login",
        "challenge": challenge,
        "device_id": dev_id or None,
        "expires_at": time.time() + CHALLENGE_TTL_SEC,
    }
    return {"challenge_id": challenge_id, "challenge": challenge, "expires_in": CHALLENGE_TTL_SEC}


@app.post("/device/verify")
def device_verify(req: Request, payload: DeviceVerifyPayload):
    prune_ephemeral()
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    ch = challenges.pop(payload.challenge_id.strip(), None)
    dev_id = payload.device_id.strip()
    if not ch or ch["type"] != "device_login" or ch["expires_at"] <= time.time() or not dev_id:
        record_failure(src_ip)
        return make_error("unauth", 401, "Authentication failed.")

    entry = device_index.get(dev_id)
    if not entry:
        record_failure(src_ip)
        return make_error("unauth", 401, "Authentication failed.")

    acc_id, dev = entry
    acc = db.get(acc_id)
    if not acc or acc.locked or is_account_backed_off(acc.access_code):
        record_failure(src_ip, acc_id)
        return make_error("unauth", 401, "Authentication failed.")

    msg = f"ACES-LOGIN|{ch['challenge']}|{dev_id}"
    if not verify_ec_signature(dev.public_key_pem, msg, payload.signature):
        record_failure(src_ip, acc.access_code)
        acc.add_audit("login_failed", req, None, f"Invalid device signature ({dev.label})")
        save_data()
        return make_error("unauth", 401, "Authentication failed.")

    for existing in list(acc.sessions):
        if existing.is_expired():
            acc.remove_session(existing)
    if len(acc.sessions) >= DEVICE_LIMIT:
        save_data()
        return make_error("too_many_devices", 401, "Maximum active session limit reached.")

    has_primary = any(s.primary_session for s in acc.sessions)
    raw_token, sess = acc.new_session(
        req,
        trusted=True,
        primary_session=not has_primary,
        auth_method="device_key",
        device_id=dev.device_id,
    )
    dev.last_used_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    acc.add_audit("login_device_key", req, sess.session_id, dev.label)
    save_data()
    record_success(src_ip, acc.access_code)

    res = JSONResponse(
        content={
            "ok": True,
            "account_id": acc.access_code,
            "device_id": dev.device_id,
            "session_id": sess.session_id,
            "trusted": True,
            "primary_session": sess.primary_session,
            "auth_method": "device_key",
        }
    )
    set_session_cookie(res, raw_token)
    return res


@app.post("/pair/start")
def pair_start(req: Request, payload: PairStartPayload):
    prune_ephemeral()
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    pub_pem = import_ec_public_key_pem(payload.device_public_key)
    if not pub_pem:
        return make_error(
            "invalid_input",
            400,
            "device_public_key must be a valid ECDSA P-256 SPKI public key.",
        )

    pair_id = secrets.token_urlsafe(20)
    code = generate_pairing_code()
    pairing_requests[pair_id] = {
        "pair_id": pair_id,
        "code": code,
        "public_key_pem": pub_pem,
        "label": sanitize_label(payload.device_label, "Paired device"),
        "status": "pending",
        "approved_account_id": None,
        "expires_at": time.time() + PAIR_TTL_SEC,
    }
    return JSONResponse(
        status_code=201,
        content={"pair_id": pair_id, "code": code, "expires_in": PAIR_TTL_SEC},
    )


@app.get("/pair/status/{pair_id}")
def pair_status(pair_id: str, req: Request):
    prune_ephemeral()
    entry = pairing_requests.get(pair_id.strip())
    if not entry or entry["expires_at"] <= time.time():
        return {"status": "expired"}
    if entry["status"] != "approved" or not entry["approved_account_id"]:
        return {"status": "pending"}

    acc = db.get(entry["approved_account_id"])
    pairing_requests.pop(pair_id.strip(), None)
    if not acc or acc.locked:
        return {"status": "expired"}

    dev = acc.register_device(entry["public_key_pem"], entry["label"])
    has_primary = any(s.primary_session for s in acc.sessions)
    raw_token, sess = acc.new_session(
        req,
        trusted=True,
        primary_session=not has_primary,
        auth_method="device_key",
        device_id=dev.device_id,
    )
    acc.add_audit("device_paired", req, sess.session_id, dev.label)
    save_data()

    res = JSONResponse(
        content={
            "status": "approved",
            "account_id": acc.access_code,
            "device_id": dev.device_id,
            "session_id": sess.session_id,
            "trusted": True,
            "primary_session": sess.primary_session,
        }
    )
    set_session_cookie(res, raw_token)
    return res


@app.post("/login_secure")
def login(req: Request, payload: LoginPayload):
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    account_id = payload.account_id.strip()
    if not account_id or account_id in FORBIDDEN_KEYS or account_id not in db:
        record_failure(src_ip)
        return make_error("unauth", 401, "Authentication failed.")

    if is_account_backed_off(account_id):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    acc = db[account_id]
    if acc.locked:
        record_failure(src_ip, account_id)
        return make_error("unauth", 401, "Authentication failed.")

    if not acc.preferences.get("allow_other_ips", False) and src_ip != acc.registrating_ip:
        record_failure(src_ip, account_id)
        return make_error("unauth", 401, "Authentication failed.")

    if acc.security_questions:
        if not payload.security_questions:
            record_failure(src_ip, account_id)
            return make_error("unauth", 401, "Authentication failed.")
        provided = {
            normalize_question_key(k): v
            for k, v in payload.security_questions.items()
            if k not in FORBIDDEN_KEYS and isinstance(v, str)
        }
        for q_key, stored_hash in acc.security_questions.items():
            if q_key not in provided or not verify_answer(provided[q_key], stored_hash):
                record_failure(src_ip, account_id)
                acc.add_audit("login_failed", req, None, "Legacy login rejected")
                save_data()
                return make_error("unauth", 401, "Authentication failed.")

    for existing in list(acc.sessions):
        if existing.is_expired():
            acc.remove_session(existing)
    if len(acc.sessions) >= DEVICE_LIMIT:
        save_data()
        return make_error("too_many_devices", 401, "Maximum active session limit reached.")

    has_primary = any(s.primary_session for s in acc.sessions)
    meta_distance = calc_metadata_distance(calc_metadata_string(req), acc.src_metadata)
    raw_token, sess = acc.new_session(
        req,
        trusted=not has_primary,
        primary_session=not has_primary,
        auth_method="legacy",
    )
    acc.add_audit("login_legacy", req, sess.session_id, "Pending approval" if has_primary else "Primary session")
    save_data()
    record_success(src_ip, account_id)

    res = JSONResponse(
        content={
            "ok": True,
            "account_id": acc.access_code,
            "session_id": sess.session_id,
            "trusted": sess.trusted,
            "primary_session": sess.primary_session,
            "auth_method": "legacy",
            "new_device": meta_distance > METADATA_THRESHOLD,
        }
    )
    set_session_cookie(res, raw_token)
    return res


@app.post("/logout")
def logout(req: Request):
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err
    acc, sess, err = resolve_authenticated_session(req)
    if err is None and acc is not None and sess is not None:
        acc.add_audit("logout", req, sess.session_id)
        acc.remove_session(sess)
        save_data()
    res = JSONResponse(content={"ok": True})
    clear_session_cookie(res)
    return res


@app.post("/recover_secure")
def recover_acc(req: Request, payload: RecoveryPayload):
    csrf_err = check_csrf(req)
    if csrf_err is not None:
        return csrf_err

    src_ip = get_client_ip(req)
    if is_rate_limited(src_ip):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    account_id = payload.id.strip()
    if not account_id or account_id in FORBIDDEN_KEYS or account_id not in db:
        record_failure(src_ip)
        return make_error("unauth", 401, "Recovery failed.")

    if is_account_backed_off(account_id):
        return make_error("limit", 429, "Too many attempts. Please try again later.")

    acc = db[account_id]
    if acc.locked:
        record_failure(src_ip, account_id)
        return make_error("unauth", 401, "Recovery failed.")

    if not verify_recovery_signature(acc.recovery_key_pub, account_id, payload.signature):
        record_failure(src_ip, account_id)
        acc.add_audit("recovery_failed", req, None, "Invalid recovery signature")
        save_data()
        return make_error("unauth", 401, "Recovery failed.")

    acc.clear_sessions()
    priv_pem = acc.rotate_recovery_key()

    enrolled_dev = None
    if payload.new_device_public_key and payload.new_device_public_key.strip():
        pub_pem = import_ec_public_key_pem(payload.new_device_public_key)
        if pub_pem:
            enrolled_dev = acc.register_device(
                pub_pem, payload.new_device_label or "Recovered device"
            )

    acc.add_audit(
        "account_recovered",
        req,
        None,
        f"Key rotated & enrolled {enrolled_dev.label}" if enrolled_dev else "Key rotated",
    )
    save_data()
    record_success(src_ip, account_id)

    res = JSONResponse(
        content={
            "id": acc.access_code,
            "recovery_secret": priv_pem,
            "device_id": enrolled_dev.device_id if enrolled_dev else None,
        }
    )
    clear_session_cookie(res)
    return res


@app.get("/secure/{id}")
def get_acc_data(id: str, req: Request):
    acc: Account = req.state.account
    return {
        "access_code": acc.access_code,
        "preferences": acc.preferences,
        "security_question_keys": list(acc.security_questions.keys()),
        "sessions": [s.sanitize() for s in acc.sessions],
        "devices": [d.sanitize() for d in acc.devices],
        "passkeys": [
            {
                "credential_id": p.get("credential_id"),
                "label": p.get("label"),
                "alg": p.get("alg"),
                "created_at": p.get("created_at"),
                "last_used_at": p.get("last_used_at"),
            }
            for p in acc.passkeys
        ],
        "audit_log": acc.audit_log[:MAX_AUDIT_EVENTS],
        "locked": acc.locked,
        "created_at": acc.created_at,
    }


@app.post("/secure/{id}/devices/add")
def add_device(id: str, payload: AddDevicePayload, req: Request):
    acc: Account = req.state.account
    sess: Session = req.state.session
    pub_pem = import_ec_public_key_pem(payload.device_public_key)
    if not pub_pem:
        return make_error("invalid_input", 400, "Invalid ECDSA P-256 public key.")
    dev = acc.register_device(pub_pem, payload.device_label or "Browser device")
    acc.add_audit("device_enrolled", req, sess.session_id, dev.label)
    save_data()
    return JSONResponse(status_code=201, content={"ok": True, "device": dev.sanitize()})


@app.post("/secure/{id}/devices/remove")
def remove_device(id: str, payload: RemoveDevicePayload, req: Request):
    acc: Account = req.state.account
    current_session: Session = req.state.session
    dev = next((d for d in acc.devices if d.device_id == payload.device_id), None)
    if dev is None:
        return make_error("not_found", 404, "Device not found.")
    acc.devices.remove(dev)
    device_index.pop(dev.device_id, None)
    removed_current = False
    for s in list(acc.sessions):
        if s.device_id == dev.device_id:
            if s.session_id == current_session.session_id:
                removed_current = True
            acc.remove_session(s)
    acc.add_audit("device_removed", req, current_session.session_id, dev.label)
    save_data()
    res = JSONResponse(content={"ok": True})
    if removed_current:
        clear_session_cookie(res)
    return res


@app.post("/secure/{id}/approve_pair")
def approve_pair(id: str, payload: ApprovePairPayload, req: Request):
    prune_ephemeral()
    acc: Account = req.state.account
    sess: Session = req.state.session
    raw_code = payload.code.strip().upper()
    if not raw_code:
        return make_error("invalid_input", 400, "Pairing code is required.")
    found = next(
        (
            v
            for v in pairing_requests.values()
            if v["status"] == "pending" and v["expires_at"] > time.time() and v["code"] == raw_code
        ),
        None,
    )
    if found is None:
        return make_error("not_found", 404, "Invalid or expired pairing code.")
    found["status"] = "approved"
    found["approved_account_id"] = acc.access_code
    acc.add_audit("pair_approved", req, sess.session_id, found["label"])
    save_data()
    return {"ok": True, "label": found["label"]}


@app.post("/secure/{id}/trust_session")
def trust_session(id: str, payload: TrustSessionPayload, req: Request):
    acc: Account = req.state.account
    current_session: Session = req.state.session
    if payload.make_primary and not current_session.primary_session:
        return make_error(
            "forbidden", 403, "Only the primary session can assign a new primary session."
        )
    target = next((s for s in acc.sessions if s.session_id == payload.session_id), None)
    if target is None:
        return make_error("not_found", 404, "Session not found.")
    target.trusted = True
    if payload.make_primary:
        for s in acc.sessions:
            s.primary_session = False
        target.primary_session = True
    acc.add_audit(
        "session_promoted" if payload.make_primary else "session_trusted",
        req,
        target.session_id,
    )
    save_data()
    return {"ok": True, "session": target.sanitize()}


@app.post("/secure/{id}/remove_session")
def remove_session(id: str, payload: RemoveSessionPayload, req: Request):
    acc: Account = req.state.account
    current_session: Session = req.state.session
    target = next((s for s in acc.sessions if s.session_id == payload.session_id), None)
    if target is None:
        return make_error("not_found", 404, "Session not found.")
    if target.primary_session and not current_session.primary_session:
        return make_error(
            "forbidden", 403, "Only the primary session can remove the primary session."
        )
    acc.remove_session(target)
    acc.add_audit("session_revoked", req, target.session_id)
    save_data()
    res = JSONResponse(content={"ok": True})
    if target.session_id == current_session.session_id:
        clear_session_cookie(res)
    return res


@app.post("/secure/{id}/preferences")
def update_preferences(id: str, payload: PreferencesPayload, req: Request):
    acc: Account = req.state.account
    sess: Session = req.state.session
    acc.preferences = {"allow_other_ips": payload.allow_other_ips}
    acc.add_audit("preferences_updated", req, sess.session_id, f"allow_other_ips={payload.allow_other_ips}")
    save_data()
    return {"ok": True, "preferences": acc.preferences}


@app.post("/secure/{id}/security_questions")
def update_security_questions(id: str, payload: SecurityQuestionsPayload, req: Request):
    acc: Account = req.state.account
    current_session: Session = req.state.session
    if acc.security_questions and not current_session.primary_session:
        return make_error(
            "forbidden", 403, "Only the primary session can modify existing security questions."
        )
    try:
        cleaned = validate_security_questions(payload.security_questions)
    except ValueError as exc:
        return make_error("invalid_input", 400, str(exc))
    acc.security_questions = {q: hash_answer(a) for q, a in cleaned.items()}
    acc.add_audit("security_questions_updated", req, current_session.session_id)
    save_data()
    return {"ok": True, "security_question_keys": list(acc.security_questions.keys())}


load_data()