"""
Tests for the Cloud Storage Bucket Scanner module (``reconx.modules.bucket``).

All network I/O is mocked via ``unittest.mock.AsyncMock`` patched over the
module's ``fetch_url`` symbol, so every test runs fully offline.  Mock
responses are real :class:`reconx.utils.network.FetchResult` instances so
that both tuple-unpacking and attribute access behave like production.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from reconx.core.config import get_default_config
from reconx.core.models import BucketResult
from reconx.modules.bucket import BucketScanner
from reconx.utils.network import FetchResult


# ---------------------------------------------------------------------------
# Sample provider response bodies
# ---------------------------------------------------------------------------

S3_LIST_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    "<Name>example</Name><Contents><Key>secret.txt</Key></Contents>"
    "</ListBucketResult>"
)

AZURE_LIST_BODY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<EnumerationResults ContainerName="https://example.blob.core.windows.net/">'
    "<Blobs><Blob><Name>backup.zip</Name></Blob></Blobs>"
    "</EnumerationResults>"
)

ACCESS_DENIED_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<Error><Code>AccessDenied</Code>"
    "<Message>Access Denied</Message></Error>"
)

NO_SUCH_BUCKET_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<Error><Code>NoSuchBucket</Code>"
    "<Message>The specified bucket does not exist</Message></Error>"
)

PUBLIC_NO_LIST_BODY = "just some object bytes, not an xml listing"


def _make_config():
    return get_default_config()


# ---------------------------------------------------------------------------
# (a) Positive detection — a listable public S3 bucket
# ---------------------------------------------------------------------------


def test_listable_public_s3_bucket_is_high_severity():
    """A single listable S3 bucket is detected as public + listable (high)."""

    def _side_effect(url, *args, **kwargs):
        # Only the bare "example" S3 endpoint is listable; everything else 404s.
        if url == "https://example.s3.amazonaws.com":
            return FetchResult(200, S3_LIST_BODY, {"Content-Type": "application/xml"})
        return FetchResult(404, NO_SUCH_BUCKET_BODY, {})

    cfg = _make_config()
    mod = BucketScanner(cfg)

    with patch(
        "reconx.modules.bucket.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 1
    finding = res.results[0]
    assert isinstance(finding, BucketResult)
    assert finding.name == "example"
    assert finding.provider == "aws-s3"
    assert finding.exists is True
    assert finding.public is True
    assert finding.listable is True
    assert finding.severity == "high"
    assert finding.status_code == 200


# ---------------------------------------------------------------------------
# (b) Clean / negative case — every candidate 404s -> zero findings
# ---------------------------------------------------------------------------


def test_no_buckets_found_yields_zero_results():
    """When every probe returns 404/NoSuchBucket, nothing is reported."""

    async def _all_404(url, *args, **kwargs):
        return FetchResult(404, NO_SUCH_BUCKET_BODY, {})

    cfg = _make_config()
    mod = BucketScanner(cfg)

    with patch("reconx.modules.bucket.fetch_url", new=AsyncMock(side_effect=_all_404)):
        ctx: dict = {}
        res = asyncio.run(mod.run("example.com", ctx))

    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []
    # Context is populated even when empty.
    assert ctx["bucket"] == []


# ---------------------------------------------------------------------------
# (c) Error / all-requests-fail — fetch_url always raises
# ---------------------------------------------------------------------------


def test_all_requests_fail_does_not_crash():
    """If every fetch raises, individual exceptions are skipped and the run
    completes cleanly with no findings (not a module-level error)."""

    async def _boom(url, *args, **kwargs):
        raise ConnectionError("network unreachable")

    cfg = _make_config()
    mod = BucketScanner(cfg)

    with patch("reconx.modules.bucket.fetch_url", new=AsyncMock(side_effect=_boom)):
        res = asyncio.run(mod.run("example.com", {}))

    # Per-probe exceptions are swallowed inside _probe, so the module still
    # completes with zero results rather than erroring out.
    assert res.status == "completed"
    assert res.result_count == 0
    assert res.results == []


def test_module_level_error_returns_error_status():
    """A failure raised before per-probe handling surfaces status='error'."""

    cfg = _make_config()
    mod = BucketScanner(cfg)

    # Force an exception in the candidate-generation phase.
    with patch(
        "reconx.modules.bucket._candidate_names",
        side_effect=RuntimeError("boom"),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "error"
    assert res.result_count == 0
    assert res.error is not None
    assert "boom" in res.error


# ---------------------------------------------------------------------------
# (d) Field / severity correctness across mixed providers
# ---------------------------------------------------------------------------


def test_field_and_severity_correctness_mixed():
    """Private (403, low), public-no-list (200, medium) and Azure-listable
    (200, high) are each classified with the correct fields."""

    def _side_effect(url, *args, **kwargs):
        # Private S3 bucket on the bare label.
        if url == "https://example.s3.amazonaws.com":
            return FetchResult(403, ACCESS_DENIED_BODY, {})
        # Public-but-not-listable GCS bucket on the bare label.
        if url == "https://storage.googleapis.com/example":
            return FetchResult(200, PUBLIC_NO_LIST_BODY, {})
        # Listable Azure container on the bare label.
        if url == (
            "https://example.blob.core.windows.net/"
            "?restype=container&comp=list"
        ):
            return FetchResult(200, AZURE_LIST_BODY, {})
        return FetchResult(404, NO_SUCH_BUCKET_BODY, {})

    cfg = _make_config()
    mod = BucketScanner(cfg)

    with patch(
        "reconx.modules.bucket.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("example.com", {}))

    assert res.status == "completed"
    assert res.result_count == 3

    by_provider = {r.provider: r for r in res.results}
    assert set(by_provider) == {"aws-s3", "gcp", "azure"}

    s3 = by_provider["aws-s3"]
    assert s3.exists is True
    assert s3.public is False
    assert s3.listable is False
    assert s3.severity == "low"
    assert s3.status_code == 403

    gcp = by_provider["gcp"]
    assert gcp.exists is True
    assert gcp.public is True
    assert gcp.listable is False
    assert gcp.severity == "medium"
    assert gcp.status_code == 200

    azure = by_provider["azure"]
    assert azure.exists is True
    assert azure.public is True
    assert azure.listable is True
    assert azure.severity == "high"
    assert azure.status_code == 200


def test_target_normalization_with_scheme():
    """Passing a full URL still derives the bare 'example' label correctly."""

    seen_urls: list[str] = []

    def _side_effect(url, *args, **kwargs):
        seen_urls.append(url)
        if url == "https://example.s3.amazonaws.com":
            return FetchResult(200, S3_LIST_BODY, {})
        return FetchResult(404, NO_SUCH_BUCKET_BODY, {})

    cfg = _make_config()
    mod = BucketScanner(cfg)

    with patch(
        "reconx.modules.bucket.fetch_url",
        new=AsyncMock(side_effect=_side_effect),
    ):
        res = asyncio.run(mod.run("https://www.example.com/path?x=1", {}))

    assert res.status == "completed"
    # The bare 'example' S3 endpoint must have been probed.
    assert "https://example.s3.amazonaws.com" in seen_urls
    assert res.result_count >= 1
    assert any(r.name == "example" for r in res.results)
