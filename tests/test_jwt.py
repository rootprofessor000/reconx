"""
Offline unit tests for the JWT discovery & weakness-analysis module.

All HTTP I/O is patched at the ``reconx.modules.jwt.fetch_url`` seam so the
suite is fully deterministic and network-free.
"""

import asyncio
import base64
import json
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import JWTResult
from reconx.modules.jwt import JWTAnalyzer
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers for forging (encode-only) test tokens — NO signing.
# ---------------------------------------------------------------------------


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _make_token(header: dict, payload: dict, sig: str = "c2lnbmF0dXJl") -> str:
    """Build a JWT-shaped string from a header + payload (sig is arbitrary)."""
    return f"{_b64url(header)}.{_b64url(payload)}.{sig}"


# A well-formed HS256 token carrying sensitive claims, with no exp.
TOKEN_HS256 = _make_token(
    {"alg": "HS256", "typ": "JWT"},
    {"sub": "1234", "email": "victim@example.com", "role": "admin"},
)

# An alg:none token (empty signature segment) — the critical case.
TOKEN_NONE = _make_token(
    {"alg": "none", "typ": "JWT"},
    {"sub": "1234", "admin": True, "exp": 9999999999},
    sig="",
)

# A clean RS256 token: valid future exp, no sensitive claims.
TOKEN_CLEAN = _make_token(
    {"alg": "RS256", "typ": "JWT"},
    {"sub": "abc", "iat": 1000, "exp": 9999999999},
)


def _fetch(status=200, body="", headers=None):
    return FetchResult(status, body, headers or {})


# ---------------------------------------------------------------------------
# (a) Clear positive detection
# ---------------------------------------------------------------------------


def test_positive_detection_cookie_and_body():
    """A JWT in Set-Cookie and a different JWT in body are both detected."""
    headers = {"Set-Cookie": f"session={TOKEN_HS256}; Path=/; HttpOnly"}
    body = f"<html><script>var t = '{TOKEN_NONE}';</script></html>"

    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, body, headers)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 2

    by_source = {r.source: r for r in res.results}
    assert "cookie" in by_source
    assert "body" in by_source

    cookie_tok = by_source["cookie"]
    assert isinstance(cookie_tok, JWTResult)
    assert cookie_tok.algorithm == "HS256"
    assert cookie_tok.claims["email"] == "victim@example.com"
    # HS256 + sensitive claims + missing exp -> all info-level -> info.
    assert cookie_tok.severity == "info"
    assert any("symmetric key" in i for i in cookie_tok.issues)
    assert any("sensitive claims" in i for i in cookie_tok.issues)
    assert any("missing exp" in i for i in cookie_tok.issues)


# ---------------------------------------------------------------------------
# (d) field / severity correctness — alg:none critical
# ---------------------------------------------------------------------------


def test_alg_none_is_critical():
    """alg:none token yields a critical severity and the bypass issue."""
    headers = {"Authorization": f"Bearer {TOKEN_NONE}"}

    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, "", headers)),
    ):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert finding.source == "header"
    assert finding.algorithm == "none"
    assert finding.severity == "critical"
    assert "alg:none signature bypass" in finding.issues
    # exp is in the far future here, so it must NOT be flagged expired.
    assert not any("expired" in i for i in finding.issues)


# ---------------------------------------------------------------------------
# (b) clean negative -> 0 findings
# ---------------------------------------------------------------------------


def test_clean_page_no_tokens():
    """A plain SPA-style 200 page with no JWTs yields zero findings."""
    body = "<html><body><div id='app'>hello world</div></body></html>"

    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, body, {"Content-Type": "text/html"})),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_garbage_eyj_string_not_flagged():
    """A non-JWT 'eyJ...'-looking blob that doesn't decode is ignored."""
    # Matches the regex shape but the payload segment is not valid JSON.
    fake = "eyJabc.eyJnotjson.sig"
    body = f"<p>{fake}</p>"

    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, body, {})),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (c) all-I/O-fails / exception -> returns without crashing
# ---------------------------------------------------------------------------


def test_fetch_failure_returns_empty_completed():
    """fetch_url returning status 0 yields a completed run with 0 findings."""
    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(0, "", {})),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0


def test_fetch_raises_is_handled():
    """An exception raised by fetch_url is swallowed per-URL, run completes."""
    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(side_effect=RuntimeError("network down")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-URL failures are skipped (gather return_exceptions), so the module
    # still completes cleanly with no findings.
    assert res.status == "completed"
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# Extra: expired-token detection + de-dup + context wiring.
# ---------------------------------------------------------------------------


def test_expired_token_flagged_low():
    """A token with a past exp is flagged 'expired token' at low severity."""
    expired = _make_token(
        {"alg": "RS256", "typ": "JWT"},
        {"sub": "x", "exp": 1},  # 1970-ish -> long expired
    )
    body = f"token={expired}"

    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, body, {})),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.result_count == 1
    finding = res.results[0]
    assert any("expired token" in i for i in finding.issues)
    assert finding.severity == "low"


def test_dedup_and_context_population():
    """The same token appearing twice is de-duped; context['jwt'] is set."""
    headers = {"X-Auth": TOKEN_CLEAN}
    body = f"<div>{TOKEN_CLEAN}</div>"  # same token, different source

    ctx: dict = {}
    mod = JWTAnalyzer(get_default_config())
    with patch(
        "reconx.modules.jwt.fetch_url",
        AsyncMock(return_value=_fetch(200, body, headers)),
    ):
        res = asyncio.run(mod.run("example.com", ctx))

    assert res.result_count == 1  # de-duped across sources
    assert "jwt" in ctx
    assert len(ctx["jwt"]) == 1
    assert ctx["jwt"][0].token == res.results[0].token
    clean = res.results[0]
    assert clean.algorithm == "RS256"
    # Clean token: future exp, no sensitive claims -> info, no issues.
    assert clean.severity == "info"
    assert clean.issues == []
