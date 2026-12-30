"""servers/utotepy/utotepy/oauth.py, pure unit tests: no daemon. PKCE, scope text, the form body and the combined error shape (CONTRACT §12)."""
import base64, hashlib
import pytest
from utotepy import oauth
from utotepy.engine import ApiError


def challenge_of(verifier):
    """S256, written here and not imported, so a shared bug cannot pass both sides."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()


def refused(fn, code, *args):
    with pytest.raises(ApiError) as caught:
        fn(*args)
    assert caught.value.status == 400 and caught.value.code == code, (caught.value.status, caught.value.code)
    assert caught.value.extra["error_description"] == caught.value.message and caught.value.hint
    return caught.value


# --- PKCE ---

@pytest.mark.parametrize("verifier", ["a" * 43, "A-._~z9" * 18 + "xx", "Z" * 128])
def test_a_matching_verifier_passes(verifier):
    assert oauth.pkce_ok(verifier, challenge_of(verifier)) is True


def test_a_different_verifier_fails():
    assert oauth.pkce_ok("a" * 43, challenge_of("b" * 43)) is False


@pytest.mark.parametrize("verifier", ["a" * 42, "a" * 129, "a" * 42 + "+", "a" * 42 + "=", "a" * 42 + "é", "a" * 42 + " ", "", None, 7, ["a" * 43]])
def test_a_verifier_outside_rfc_7636_fails_even_when_its_hash_matches(verifier):
    """43 to 128 characters of [A-Za-z0-9-._~]. Nothing else, and never an exception: a non-ASCII str would raise in compare_digest."""
    challenge = challenge_of(verifier) if isinstance(verifier, str) and verifier.isascii() else "a" * 43
    assert oauth.pkce_ok(verifier, challenge) is False


def test_the_challenge_is_compared_whole():
    verifier = "q" * 50
    assert oauth.pkce_ok(verifier, challenge_of(verifier) + "=") is False
    assert oauth.pkce_ok(verifier, challenge_of(verifier)[:-1]) is False
    assert oauth.pkce_ok(verifier, None) is False


# --- scope ---

def test_scope_parses_into_ordered_entries():
    assert oauth.parse_scope("example/week-planner/household:write a-7k2/notes/main:read example/week-planner/household:read") == [
        ("example/week-planner/household", ["write", "read"]), ("a-7k2/notes/main", ["read"])]
    assert oauth.parse_scope("  home:admin  ") == [("home", ["admin"])]   # an ancestor ns


@pytest.mark.parametrize("text", ["", " ", "home", "home:", ":read", "home:own", "Home/a/b:read", "home/a/b/c:read", "home/a/b:read:write",
                                  "home//b:read", None, 7])
def test_a_bad_scope_is_invalid_scope(text):
    refused(oauth.parse_scope, "invalid_scope", text)


def test_scope_formats_back():
    entries = [("a/b/c", ["read", "write"]), ("d", ["admin"])]
    assert oauth.format_scope(entries) == "a/b/c:read a/b/c:write d:admin"
    assert oauth.parse_scope(oauth.format_scope(entries)) == entries


# --- the form body ---

FORM = "application/x-www-form-urlencoded"


def test_a_form_parses():
    assert oauth.parse_form(FORM, b"grant_type=authorization_code&code=a%2Bb&client_id=x") == {
        "grant_type": "authorization_code", "code": "a+b", "client_id": "x"}
    assert oauth.parse_form(FORM + "; charset=UTF-8", b"a=1") == {"a": "1"}
    assert oauth.parse_form(" Application/X-WWW-Form-Urlencoded ", b"") == {}


def test_a_blank_value_is_as_if_omitted():
    """RFC 6749 §3.1: a parameter sent without a value is treated as omitted."""
    assert oauth.parse_form(FORM, b"code=a&code_verifier=") == {"code": "a"}


@pytest.mark.parametrize("content_type,raw", [
    ("application/json", b'{"grant_type":"authorization_code"}'), (None, b"a=1"), ("text/plain", b"a=1"),
    (FORM, b"code=a&code=b"), (FORM, b"code=%ff"), (FORM, b"\xff=1"), (FORM, b"a=1&code=x&code="),
])
def test_anything_else_is_invalid_request(content_type, raw):
    error = refused(oauth.parse_form, "invalid_request", content_type, raw)
    assert "%ff" not in error.message and "\\xff" not in error.message


def test_too_many_parameters_says_so():
    """Past 32 fields the body is refused for its size, not called bad UTF-8, which would send the client to fix the wrong thing."""
    error = refused(oauth.parse_form, "invalid_request", FORM, "&".join(f"p{i}=v" for i in range(33)).encode())
    assert "too many parameters" in error.message, error.message
    assert "UTF-8" not in error.message
    assert oauth.parse_form(FORM, "&".join(f"p{i}=v" for i in range(32)).encode())["p31"] == "v"


def test_a_repeated_parameter_names_only_a_known_name():
    """The name is text the client sent, and a client can put a secret where a name goes. Only a parameter this endpoint knows is named."""
    secret = "dr_" + "s" * 43
    error = refused(oauth.parse_form, "invalid_request", FORM, f"{secret}=1&{secret}=2".encode())
    assert secret not in error.message and "s" * 10 not in error.message, error.message
    assert "code" in refused(oauth.parse_form, "invalid_request", FORM, b"code=a&code=b").message


# --- errors ---

def test_error_carries_both_shapes():
    error = oauth.error(400, "invalid_grant", "this code is used", "Start again.")
    assert (error.status, error.code, error.message, error.hint) == (400, "invalid_grant", "this code is used", "Start again.")
    assert error.extra == {"error_description": "this code is used"}


def test_combined_adds_the_description_except_for_origin_and_moved():
    plain = ApiError(401, "dpop_required", "needs a proof", "Sign one.", headers={"WWW-Authenticate": "DPoP"})
    assert oauth.combined(plain).extra["error_description"] == "needs a proof"
    assert oauth.combined(plain).headers == {"WWW-Authenticate": "DPoP"}
    for code, status in (("origin_refused", 403), ("moved", 410)):
        kept = ApiError(status, code, "no", "Do this.")
        assert oauth.combined(kept).extra == {}, "§12: these keep error, message and hint, and nothing else"
