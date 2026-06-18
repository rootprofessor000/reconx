"""
Tests for the GitScanner (exposed VCS / sensitive file) module.

All network I/O is mocked via ``reconx.modules.git.fetch_url`` so the suite
runs fully offline.  Responses are returned as real ``FetchResult`` objects
so both tuple-unpacking and attribute access behave like production.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import GitExposureResult
from reconx.modules.git import GitScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

#: Realistic raw-file bodies for each genuinely-exposed path.
_EXPOSED_BODIES: dict[str, str] = {
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
    "/.git/index": "DIRC\x00\x00\x00\x02\x00\x00\x00\x05",
    "/.git/logs/HEAD": (
        "0000000000000000000000000000000000000000 "
        "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 "
        "Dev <dev@example.com> 1700000000 +0000\tcommit (initial)"
    ),
    "/.svn/entries": "12\n\ndir\n28\nsvn://svn.example.com/repo\n",
    "/.svn/wc.db": "SQLite format 3\x00...binary...",
    "/.hg/requires": "revlogv1\ndotencode\nfncache\nstore\n",
    "/.env": "APP_KEY=base64:secretvalue\nDB_PASSWORD=hunter2\n",
    "/.DS_Store": "\x00\x00\x00\x01Bud1\x00\x00",
    "/.git-credentials": "https://user:token123@github.com\n",
    "/.htpasswd": "admin:$apr1$abcd$xyz123\n",
}

#: A generic SPA / catch-all HTML page a server might return for any path.
_SPA_HTML = (
    "<!DOCTYPE html><html><head><title>App</title></head>"
    "<body><div id='root'>Not Found</div></body></html>"
)


def _make_fetch(body_map: dict[str, str], status: int = 200):
    """Return an async side_effect that serves bodies keyed by URL suffix.

    Any URL whose path is not in *body_map* receives the SPA HTML page,
    simulating a catch-all 200 that must NOT be flagged as a finding.
    """

    async def _side_effect(url, *args, **kwargs):
        for path, body in body_map.items():
            if url.endswith(path):
                return FetchResult(status, body, {"Content-Type": "text/plain"})
        # Catch-all: server returns 200 SPA for everything else.
        return FetchResult(200, _SPA_HTML, {"Content-Type": "text/html"})

    return _side_effect


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_positive_detection_all_paths():
    """Every curated path served with genuine content is detected."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_make_fetch(_EXPOSED_BODIES)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    # All 11 curated probe paths should be flagged.
    assert res.result_count == 11
    found_paths = {r.path for r in res.results}
    assert found_paths == set(_EXPOSED_BODIES.keys())


def test_clean_target_zero_findings():
    """A target that returns SPA HTML for every path yields no findings."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    async def _all_html(url, *args, **kwargs):
        return FetchResult(200, _SPA_HTML, {"Content-Type": "text/html"})

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_all_html),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_all_requests_fail_returns_status_without_crashing():
    """When every fetch raises, the module returns completed with 0 findings."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    async def _boom(url, *args, **kwargs):
        raise ConnectionError("network down")

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_boom),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-probe exceptions are skipped (return_exceptions=True), so the run
    # completes cleanly with no findings rather than crashing.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.module_name == "git"


def test_field_and_severity_correctness():
    """Field values and severities are populated correctly on results."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    # Serve only .env (critical) and .git/config (high) genuinely.
    body_map = {
        "/.env": _EXPOSED_BODIES["/.env"],
        "/.git/config": _EXPOSED_BODIES["/.git/config"],
    }

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_make_fetch(body_map)),
    ):
        res = asyncio.run(mod.run("https://example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 2

    by_path = {r.path: r for r in res.results}

    env = by_path["/.env"]
    assert isinstance(env, GitExposureResult)
    assert env.exposure_type == "env"
    assert env.severity == "critical"
    assert env.status_code == 200
    assert env.content_length == len(_EXPOSED_BODIES["/.env"])
    assert env.url == "https://example.com/.env"
    assert env.evidence  # non-empty reason + snippet
    assert len(env.evidence) <= 200

    gitcfg = by_path["/.git/config"]
    assert gitcfg.exposure_type == "git"
    assert gitcfg.severity == "high"
    assert "[core]" in gitcfg.evidence


def test_binary_magic_validation():
    """Binary magic checks (DIRC, SQLite, Bud1) match correctly."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    body_map = {
        "/.git/index": _EXPOSED_BODIES["/.git/index"],
        "/.svn/wc.db": _EXPOSED_BODIES["/.svn/wc.db"],
        "/.DS_Store": _EXPOSED_BODIES["/.DS_Store"],
    }

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_make_fetch(body_map)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.result_count == 3
    by_path = {r.path: r for r in res.results}
    assert by_path["/.git/index"].exposure_type == "git"
    assert by_path["/.svn/wc.db"].exposure_type == "svn"
    assert by_path["/.DS_Store"].exposure_type == "ds_store"
    assert by_path["/.DS_Store"].severity == "low"


def test_non_200_status_is_rejected():
    """A 404 with valid-looking body is not flagged as exposed."""
    cfg = get_default_config()
    mod = GitScanner(cfg)

    with patch(
        "reconx.modules.git.fetch_url",
        new=AsyncMock(side_effect=_make_fetch(_EXPOSED_BODIES, status=404)),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 0
