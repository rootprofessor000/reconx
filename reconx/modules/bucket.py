"""
Cloud Storage Bucket Scanner Module for ReconX.

This module performs cloud storage bucket discovery and exposure analysis
across the three major providers — Amazon S3, Google Cloud Storage (GCS),
and Microsoft Azure Blob Storage.  Starting from the target domain it
derives a small set of plausible bucket name labels, combines them with
common naming affixes, and anonymously probes each provider endpoint to
determine whether a bucket exists and — if so — whether it is publicly
readable or even fully listable.

Detection logic (false-positive conscious):
  * HTTP 200 + a provider listing marker (e.g. ``<ListBucketResult`` for S3,
    ``<EnumerationResults`` for Azure) -> bucket is public AND listable
    (severity: high).
  * HTTP 200 without a listing marker -> public but not listable
    (severity: medium).
  * HTTP 403 or an ``AccessDenied`` body marker -> bucket exists but is
    private (severity: low).
  * HTTP 404 / ``NoSuchBucket`` -> bucket does not exist; no result emitted.

Only buckets that actually exist (200 or 403) are reported, and response
*content* — not merely the status code — is inspected to keep false
positives to a minimum.

DISCLAIMER — ETHICAL USE ONLY
------------------------------
This tool is designed exclusively for **authorised** security assessments.
Probing cloud storage that you do not own or lack explicit, written
permission to test may be illegal in your jurisdiction.  The authors accept
no liability for misuse.  Always obtain proper authorisation before running
any scan.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from reconx.core.logger import get_module_logger
from reconx.core.models import BucketResult, ModuleResult
from reconx.modules.base import ReconModule
from reconx.utils.network import fetch_url

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Common affixes appended to a base label to build candidate bucket names.
DEFAULT_AFFIXES: list[str] = [
    "",
    "-www",
    "-assets",
    "-static",
    "-media",
    "-cdn",
    "-backup",
    "-backups",
    "-dev",
    "-staging",
    "-prod",
    "-data",
    "-uploads",
    "-files",
    "-public",
    "-private",
    "-logs",
    "-db",
    "-images",
    "-s3",
]

#: Hard cap on the number of candidate bucket names to keep the scan fast.
MAX_CANDIDATES: int = 40

#: Body markers that indicate an anonymously listable bucket per provider.
S3_LIST_MARKER: str = "<ListBucketResult"
AZURE_LIST_MARKER: str = "<EnumerationResults"

#: Markers signalling the bucket exists but access is denied.
ACCESS_DENIED_MARKERS: tuple[str, ...] = ("<Code>AccessDenied", "AccessDenied")

#: Markers signalling the bucket does not exist.
NO_SUCH_BUCKET_MARKERS: tuple[str, ...] = ("<Code>NoSuchBucket", "NoSuchBucket")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _base_labels(target: str) -> list[str]:
    """Derive base bucket-name labels from *target*.

    Strips any scheme / path, then produces three candidate seeds:
      * the second-level label (``example.com`` -> ``example``),
      * the full host (``example.com``),
      * a dashed form of the full host (``example-com``).

    Returns a de-duplicated, order-preserving list of non-empty labels.
    """
    host = target.strip()
    if "://" in host:
        host = urlparse(host).netloc or urlparse(host).path
    # Drop any leftover path / port / credentials.
    host = host.split("/", 1)[0].split("@")[-1].split(":")[0].strip().lower()
    host = host.strip(".")

    labels: list[str] = []

    if host:
        parts = host.split(".")
        # Second-level label (e.g. "example" from "example.com" or
        # "example.co.uk"). Falls back to the host itself for bare labels.
        if len(parts) >= 2:
            second_level = parts[-2]
        else:
            second_level = parts[0]
        if second_level:
            labels.append(second_level)
        # Full host (e.g. "example.com").
        labels.append(host)
        # Dashed full host (e.g. "example-com").
        labels.append(host.replace(".", "-"))

    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for label in labels:
        if label and label not in seen:
            seen.add(label)
            unique.append(label)
    return unique


def _candidate_names(target: str, affixes: list[str]) -> list[str]:
    """Build a capped, de-duplicated list of candidate bucket names."""
    candidates: list[str] = []
    seen: set[str] = set()
    for label in _base_labels(target):
        for affix in affixes:
            name = f"{label}{affix}"
            if name and name not in seen:
                seen.add(name)
                candidates.append(name)
            if len(candidates) >= MAX_CANDIDATES:
                return candidates
    return candidates


def _provider_url(provider: str, name: str) -> str:
    """Return the probe URL for *name* on *provider*."""
    if provider == "aws-s3":
        return f"https://{name}.s3.amazonaws.com"
    if provider == "gcp":
        return f"https://storage.googleapis.com/{name}"
    if provider == "azure":
        return f"https://{name}.blob.core.windows.net/?restype=container&comp=list"
    raise ValueError(f"Unknown provider: {provider}")


def _is_listable(provider: str, body: str) -> bool:
    """Return ``True`` if *body* shows an anonymous bucket listing."""
    if not body:
        return False
    if provider == "azure":
        return AZURE_LIST_MARKER in body
    if provider == "aws-s3":
        return S3_LIST_MARKER in body
    # GCP returns S3-style XML; accept the S3 marker, or an XML doc that
    # clearly enumerates objects via <Contents>.
    if S3_LIST_MARKER in body:
        return True
    if "<?xml" in body and "<Contents" in body:
        return True
    return False


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class BucketScanner(ReconModule):
    """Cloud storage bucket discovery & exposure scanner.

    Derives candidate bucket names from the target domain and anonymously
    probes S3, GCS, and Azure Blob endpoints, reporting any bucket that
    exists along with its public / listable exposure level.

    Writes its results into ``context['bucket']``.
    """

    name: str = "bucket"
    description: str = "Cloud storage bucket discovery & exposure (S3/GCS/Azure)"

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self.logger = get_module_logger(self.name)

    # -- public API ----------------------------------------------------------

    async def run(
        self,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the bucket scan against *target*.

        Parameters
        ----------
        target:
            The target domain or URL (e.g. ``example.com``).
        context:
            Shared context dict.  Results are written back to
            ``context['bucket']``.

        Returns
        -------
        ModuleResult
            Aggregated results of the scan.
        """
        start = self.now()
        context = context if context is not None else {}
        results: list[BucketResult] = []

        try:
            opts = getattr(self.config, "module_options", {}).get(self.name, {})
            affixes = opts.get("affixes", DEFAULT_AFFIXES)
            if not isinstance(affixes, list) or not affixes:
                affixes = DEFAULT_AFFIXES
            providers = opts.get("providers", ["aws-s3", "gcp", "azure"])
            if not isinstance(providers, list) or not providers:
                providers = ["aws-s3", "gcp", "azure"]

            candidates = _candidate_names(target, affixes)
            self.logger.info(
                "Bucket scan starting — %d candidate name(s) across %d provider(s)",
                len(candidates),
                len(providers),
            )

            semaphore = asyncio.Semaphore(self.max_concurrency)
            tasks = [
                self._probe(provider, name, semaphore)
                for name in candidates
                for provider in providers
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)

            for item in raw_results:
                if isinstance(item, BaseException):
                    self.logger.warning("Probe task raised an exception: %s", item)
                    continue
                if item is not None:
                    results.append(item)

            context[self.name] = results
            self.logger.info(
                "Bucket scan finished — %d exposed/existing bucket(s) found",
                len(results),
            )
            return self.make_result(results, start)

        except Exception as exc:  # noqa: BLE001
            self.logger.error("Bucket scan failed: %s", exc, exc_info=True)
            return self.make_result(
                [], start, status="error", error=str(exc)
            )

    # -- private helpers -----------------------------------------------------

    async def _probe(
        self,
        provider: str,
        name: str,
        semaphore: asyncio.Semaphore,
    ) -> BucketResult | None:
        """Probe a single ``(provider, name)`` combination.

        Returns a :class:`BucketResult` if the bucket exists (HTTP 200 or
        403), otherwise ``None``.
        """
        async with semaphore:
            url = _provider_url(provider, name)
            self.logger.debug("Probing %s bucket %s -> %s", provider, name, url)
            try:
                status_code, body, _headers = await fetch_url(
                    url, timeout=int(self.timeout)
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Failed to probe %s: %s", url, exc)
                return None

            return self._interpret(provider, name, url, status_code, body or "")

    def _interpret(
        self,
        provider: str,
        name: str,
        url: str,
        status_code: int,
        body: str,
    ) -> BucketResult | None:
        """Map an HTTP response to a :class:`BucketResult` (or ``None``)."""
        # Explicit "does not exist" -> never a finding.
        if status_code == 404 or any(m in body for m in NO_SUCH_BUCKET_MARKERS):
            return None

        # Public bucket (HTTP 200) — distinguish listable vs. merely public.
        if status_code == 200:
            listable = _is_listable(provider, body)
            if listable:
                severity = "high"
                evidence = (
                    f"Public {provider} bucket '{name}' returned 200 and lists "
                    f"its contents anonymously"
                )
            else:
                severity = "medium"
                evidence = (
                    f"Public {provider} bucket '{name}' returned 200 "
                    f"(readable but no anonymous listing detected)"
                )
            return BucketResult(
                name=name,
                provider=provider,
                url=url,
                exists=True,
                public=True,
                listable=listable,
                status_code=status_code,
                severity=severity,
                evidence=evidence,
            )

        # Bucket exists but access is denied (private).
        if status_code == 403 or any(m in body for m in ACCESS_DENIED_MARKERS):
            return BucketResult(
                name=name,
                provider=provider,
                url=url,
                exists=True,
                public=False,
                listable=False,
                status_code=status_code if status_code else 403,
                severity="low",
                evidence=(
                    f"{provider} bucket '{name}' exists but access is denied "
                    f"(private)"
                ),
            )

        # Anything else (network error, unexpected status) -> no finding.
        return None
