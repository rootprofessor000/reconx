"""
Tests for the CMS Fingerprinting module (reconx.modules.cms.CMSScanner).

All network I/O is mocked via AsyncMock so the suite runs fully offline.
The real ``CMSScanner`` class is exercised end-to-end through ``run()``.
"""

import asyncio
import json
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import CMSResult
from reconx.modules.cms import CMSScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

WORDPRESS_GENERATOR_BODY = """
<!DOCTYPE html>
<html>
<head>
  <meta name="generator" content="WordPress 6.4.2" />
  <link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css" />
</head>
<body>
  <script src="/wp-includes/js/jquery.js"></script>
  <p>Hello world from a WordPress site.</p>
</body>
</html>
"""

DRUPAL_BODY = """
<!DOCTYPE html>
<html>
<head><title>Some Site</title></head>
<body>
  <script>window.Drupal.settings = {};</script>
  <img src="/sites/default/files/logo.png" />
</body>
</html>
"""

CLEAN_BODY = """
<!DOCTYPE html>
<html>
<head><title>Just a static page</title></head>
<body><h1>Welcome</h1><p>No CMS here.</p></body>
</html>
"""

JSON_HEADERS = {"Content-Type": "application/json"}
HTML_HEADERS = {"Content-Type": "text/html"}


def _wp_side_effect(*responses_by_suffix):
    """Build a fetch_url side_effect that dispatches on URL suffix.

    ``responses_by_suffix`` is an iterable of ``(suffix, FetchResult)`` tuples.
    The base page (no matching suffix) uses the first entry whose suffix is "".
    """
    table = list(responses_by_suffix)

    async def _fake(url, *args, **kwargs):
        for suffix, result in table:
            if suffix and url.rstrip("/").endswith(suffix.rstrip("/")):
                return result
        # default / base page
        for suffix, result in table:
            if suffix == "":
                return result
        return FetchResult(404, "", {})

    return _fake


# ---------------------------------------------------------------------------
# (a) Positive detection — WordPress via generator meta + confirmed paths
# ---------------------------------------------------------------------------


def test_wordpress_positive_detection():
    """A WordPress generator tag plus confirmed paths yields a high-confidence
    CMSResult with version, detected_paths and interesting findings."""

    base = FetchResult(200, WORDPRESS_GENERATOR_BODY, HTML_HEADERS)
    wp_login = FetchResult(200, "<form>login</form>", HTML_HEADERS)
    wp_json = FetchResult(200, "{}", JSON_HEADERS)
    readme = FetchResult(200, "<h1>WordPress</h1><p>Version 6.4.2</p>", HTML_HEADERS)
    wp_content = FetchResult(200, "Index of /wp-content", HTML_HEADERS)
    rest_users = FetchResult(
        200,
        json.dumps([{"id": 1, "name": "admin", "slug": "admin"}]),
        JSON_HEADERS,
    )

    side_effect = _wp_side_effect(
        ("", base),
        ("/wp-login.php", wp_login),
        ("/wp-json", wp_json),
        ("/readme.html", readme),
        ("/wp-content", wp_content),
        ("/wp-json/wp/v2/users", rest_users),
    )

    mod = CMSScanner(get_default_config())
    with patch("reconx.modules.cms.fetch_url", new=AsyncMock(side_effect=side_effect)):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, CMSResult)
    assert finding.cms == "WordPress"
    assert finding.version == "6.4.2"
    assert finding.confidence >= 0.9
    assert finding.url == "https://example.com"
    # Confirmed paths recorded (the REST users probe is not a confirm path).
    assert "/wp-login.php" in finding.detected_paths
    assert "/readme.html" in finding.detected_paths
    # Interesting findings surfaced.
    assert "Readme exposed (version disclosure)" in finding.interesting_findings
    assert "User enumeration via REST API" in finding.interesting_findings
    # Evidence references the generator signal.
    assert "generator" in finding.evidence.lower()


# ---------------------------------------------------------------------------
# (b) Clean / negative case — no CMS detected
# ---------------------------------------------------------------------------


def test_clean_site_no_detection():
    """A plain static page with no CMS markers yields zero findings but a
    completed status."""

    base = FetchResult(200, CLEAN_BODY, HTML_HEADERS)

    mod = CMSScanner(get_default_config())
    with patch(
        "reconx.modules.cms.fetch_url", new=AsyncMock(return_value=base)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail case — base fetch returns nothing
# ---------------------------------------------------------------------------


def test_all_requests_fail_no_crash():
    """When the base fetch fails (status 0, empty body) the module returns a
    completed status with zero findings and does not crash."""

    failed = FetchResult(0, "", {}, error="request failed")

    mod = CMSScanner(get_default_config())
    with patch(
        "reconx.modules.cms.fetch_url", new=AsyncMock(return_value=failed)
    ):
        res = asyncio.run(mod.run("does-not-resolve.invalid", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_base_fetch_exception_returns_error():
    """If fetch_url raises on the base request, the module returns an error
    ModuleResult (not an exception)."""

    mod = CMSScanner(get_default_config())
    with patch(
        "reconx.modules.cms.fetch_url",
        new=AsyncMock(side_effect=RuntimeError("boom")),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "error"
    assert res.error is not None
    assert "boom" in res.error
    assert res.result_count == 0


# ---------------------------------------------------------------------------
# (d) Field / confidence correctness on the result model
# ---------------------------------------------------------------------------


def test_drupal_body_marker_field_correctness():
    """A Drupal site detected only by body markers (no generator) should set
    cms/url/confidence correctly and stay below the generator-grade score when
    no confirm paths respond."""

    base = FetchResult(200, DRUPAL_BODY, HTML_HEADERS)
    # All confirmation paths 404 -> not added to detected_paths.
    not_found = FetchResult(404, "", {})

    async def _side_effect(url, *args, **kwargs):
        if url.rstrip("/").endswith("example.com"):
            return base
        return not_found

    mod = CMSScanner(get_default_config())
    with patch(
        "reconx.modules.cms.fetch_url", new=AsyncMock(side_effect=_side_effect)
    ):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, CMSResult)
    assert finding.cms == "Drupal"
    assert finding.url == "https://example.com"
    # Body markers only, no confirmed paths -> below generator-grade (0.9).
    assert 0.0 < finding.confidence < 0.9
    assert finding.detected_paths == []
    assert "body marker" in finding.evidence.lower()
    assert finding.version is None  # no version available from body markers alone

    # context is written back under the module name on success.
    ctx: dict = {}
    asyncio.run(mod.run("https://example.com", ctx))
    assert mod.name in ctx
    assert isinstance(ctx[mod.name], list)


def test_drupal_confirmed_path_boosts_confidence():
    """A Drupal body marker corroborated by a confirmed path (/user/login 200)
    should reach the ~0.85 confidence band and record the path."""

    base = FetchResult(200, DRUPAL_BODY, HTML_HEADERS)
    user_login = FetchResult(200, "<form id='user-login-form'></form>", HTML_HEADERS)
    changelog = FetchResult(200, "Drupal 9.5.0, 2023-01-04\n- fixes", HTML_HEADERS)
    not_found = FetchResult(404, "", {})

    async def _side_effect(url, *args, **kwargs):
        u = url.rstrip("/")
        if u.endswith("example.com"):
            return base
        if u.endswith("/user/login"):
            return user_login
        if u.endswith("/CHANGELOG.txt"):
            return changelog
        return not_found

    mod = CMSScanner(get_default_config())
    with patch(
        "reconx.modules.cms.fetch_url", new=AsyncMock(side_effect=_side_effect)
    ):
        res = asyncio.run(mod.run("example.com", {}))

    finding = res.results[0]
    assert finding.cms == "Drupal"
    assert "/user/login" in finding.detected_paths
    assert finding.confidence >= 0.85
    # Version extracted from the CHANGELOG header line.
    assert finding.version == "9.5.0"
