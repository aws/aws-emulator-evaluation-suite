"""start-content-upload-url-expiry-follows-requested-lifetime."""
from __future__ import annotations

import re
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-content-upload-url-expiry-follows-requested-lifetime"
GROUP = "data-plane"
SERVICES = ["wisdom"]

# Allowance for clock difference between the caller and the service, in seconds.
_SKEW_S = 10

# knowledgeBaseId follows the model's Uuid pattern.
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _uuid(value, what: str) -> str:
    """Return ``value`` once it matches the Uuid pattern; a mismatch names its type and length."""
    assert isinstance(value, str) and _UUID.match(value), (
        f"{what} does not match the Uuid pattern: {type(value).__name__} of "
        f"{len(value) if isinstance(value, str) else 0} chars"
    )
    return value


def _sized(value, what: str, longest: int) -> str:
    """Return ``value`` once it is a string of 1 to ``longest`` chars, its length in the model."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} is a {type(value).__name__} outside 1 to {longest} chars"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _slot(wisdom, kb_id: str, minutes: int) -> tuple[float, dict, float]:
    """Request an upload URL living ``minutes``; return the clock before, the answer, the clock after."""
    before = time.time()
    answer = wisdom.start_content_upload(
        knowledgeBaseId=kb_id, contentType="text/plain", presignedUrlTimeToLive=minutes
    )
    return before, answer, time.time()


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """StartContentUpload's urlExpiry lies the requested number of minutes after the request, at the
    smallest and the largest lifetime it accepts, and each URL takes the upload it was minted for.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_amazon-q-connect_StartContentUpload.html
    """
    wisdom = ctx.client("wisdom")
    kb_id = _uuid(wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledgeBaseId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                  "ResourceNotFoundException")
    )

    upload_ids = set()
    windows = {}
    for minutes in (1, 60):
        before, answer, after = _slot(wisdom, kb_id, minutes)
        expiry = answer["urlExpiry"].timestamp()
        low, high = before + minutes * 60 - _SKEW_S, after + minutes * 60 + _SKEW_S
        assert low <= expiry <= high, (
            f"a {minutes}-minute upload URL expires {expiry - before:.0f}s after the request, "
            f"expected about {minutes * 60}s"
        )
        upload_ids.add(_sized(answer["uploadId"], "uploadId", 1200))
        windows[minutes] = (before, expiry, after)

        target, routing = ctx.endpoint_route(answer["url"])
        request = urllib.request.Request(
            target, data=b"lifetime probe body", method="PUT",
            headers={**answer["headersToInclude"], **routing},
        )
        with urllib.request.urlopen(request, timeout=30) as put:
            assert put.status == 200, (
                f"PUT to the {minutes}-minute upload URL answered {put.status!r}, expected 200"
            )

    assert len(upload_ids) == 2, "two StartContentUpload calls returned the same uploadId"

    # The two lifetimes differ by 59 minutes; the expiries differ by that plus the time between
    # the two requests, so a lifetime ignored or misread in minutes fails here.
    first_before, first_expiry, _ = windows[1]
    _, last_expiry, last_after = windows[60]
    gap = last_expiry - first_expiry
    assert 59 * 60 - 5 <= gap <= 59 * 60 + (last_after - first_before) + 5, (
        f"the 60-minute URL expires {gap:.0f}s after the 1-minute one, expected about {59 * 60}s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
