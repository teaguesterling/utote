"""OAuth 2.1 shapes (CONTRACT §12): the form body, the combined error shape, PKCE and scope text.
Pure functions. The routes are in servers/utotepy/utotepy/app.py."""
import base64, hashlib, re, secrets
from urllib.parse import parse_qsl

from .engine import EXPANSION, ApiError, format_scope, valid_ns   # format_scope is here for the routes

FORM = "application/x-www-form-urlencoded"
VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")   # RFC 7636 §4.1
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")        # base64url SHA-256, no padding
KEEPS_CONTRACT_SHAPE = {"origin_refused", "moved"}  # §12: error, message and hint, and nothing else (§1a)
MAX_FIELDS = 32
# The only names a refusal may repeat: any other name is client text, and could be a secret.
KNOWN_PARAMETERS = {"grant_type", "code", "code_verifier", "redirect_uri", "refresh_token", "device_code", "scope", "client_id"}
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"   # RFC 8628 §6.1: no vowels, so no words; no digits, so no 0/O or 1/I


def error(status, code, description, hint):
    """A refusal that a standard OAuth client reads (error, error_description) and that this contract reads (message, hint)."""
    return ApiError(status, code, description, hint, error_description=description)


def combined(api_error):
    """The token endpoint's form for any refusal raised beneath it, such as dpop_required or too_large."""
    if api_error.code not in KEEPS_CONTRACT_SHAPE:
        api_error.extra = {**api_error.extra, "error_description": api_error.message}
    return api_error


def parse_form(content_type, raw):
    """application/x-www-form-urlencoded only. A repeated parameter is refused (RFC 6749 §3.2), and a blank one counts as omitted (§3.1).
    No message repeats a value, because a value may be a code or a verifier."""
    if (content_type or "").split(";", 1)[0].strip().lower() != FORM:
        raise error(400, "invalid_request", "the body must be application/x-www-form-urlencoded",
                    "Send the parameters as a form, with Content-Type: application/x-www-form-urlencoded.")
    try:
        pairs = parse_qsl(raw.decode("ascii"), keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=MAX_FIELDS)
    except UnicodeDecodeError:   # a ValueError too, so it is caught first
        raise error(400, "invalid_request", "the form body is not valid percent-encoded UTF-8", "Percent-encode each value as UTF-8.")
    except ValueError:   # parse_qsl past max_num_fields
        raise error(400, "invalid_request", f"the form body has too many parameters, over {MAX_FIELDS}", "Send only the parameters of the grant type.")
    names = [name for name, _ in pairs]
    repeated = next((name for name in names if names.count(name) > 1), None)
    if repeated is not None:
        what = f"the parameter {repeated}" if repeated in KNOWN_PARAMETERS else "a parameter"
        raise error(400, "invalid_request", f"{what} is sent more than once", "Send each parameter once.")
    return {name: value for name, value in pairs if value != ""}


def pkce_ok(verifier, challenge):
    """S256 only (RFC 7636 §4.6). A verifier outside 43 to 128 characters of [A-Za-z0-9-._~] fails, whatever its hash."""
    if not isinstance(verifier, str) or not VERIFIER.fullmatch(verifier) or not isinstance(challenge, str):
        return False
    made = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return secrets.compare_digest(made.encode(), challenge.encode("utf-8", "replace"))


def parse_scope(text):
    """Space-separated <ns>:<right> items (§12 Scopes). Returns [(ns, [rights])] in first-seen order. Any bad item refuses the whole scope."""
    items = text.split() if isinstance(text, str) else []
    if not items:
        raise error(400, "invalid_scope", "the scope names no item", "Send items such as provider/app/instance:write, separated by spaces.")
    entries = {}
    for item in items:
        ns, _, right = item.rpartition(":")
        if not ns or not valid_ns(ns) or right not in EXPANSION:
            raise error(400, "invalid_scope", f"the scope item {item[:80]!r} is not <ns>:<right>",
                        f"Name a namespace node and one of: {', '.join(EXPANSION)}.")
        rights = entries.setdefault(ns, [])
        if right in rights:
            raise error(400, "invalid_scope", f"the scope item {item[:80]!r} is sent more than once", "Send each item once.")
        rights.append(right)
    return list(entries.items())


def new_user_code():
    """8 characters from the alphabet, kept without the hyphen. Shown as XXXX-XXXX by show_user_code."""
    return "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))


def show_user_code(code):
    return f"{code[:4]}-{code[4:]}"


def normalize_user_code(text):
    """Case, ASCII spaces and hyphens do not count (§12). Returns None for anything else outside the alphabet.
    Each character is checked before upper-casing, because str.upper() maps some non-ASCII letters into the alphabet (\u017f to S)."""
    if not isinstance(text, str):
        return None
    stripped = text.replace(" ", "").replace("-", "")
    if len(stripped) != 8 or not all(c in USER_CODE_ALPHABET or c in USER_CODE_ALPHABET.lower() for c in stripped):
        return None
    return stripped.upper()
