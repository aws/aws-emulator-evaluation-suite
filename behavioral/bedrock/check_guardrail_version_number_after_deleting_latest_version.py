"""guardrail-version-number-after-deleting-latest-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-version-number-after-deleting-latest-version"
GROUP = "guardrail-versions"
SERVICES = ["bedrock"]


def _draft_ready(bedrock, gid: str, budget_s: float = 120.0) -> None:
    """Wait for the draft to settle at READY between publishes."""
    end = time.monotonic() + budget_s
    now = None
    while time.monotonic() < end:
        now = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if now == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"the draft never settled at READY; it was {now!r}")


def _converge(read, want: set[str], budget_s: float = 60.0) -> set[str]:
    """Re-read a listing until it equals ``want`` or the budget ends; return the last read."""
    end = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > end:
            return got
        time.sleep(2)


def _versions_now(bedrock, gid: str) -> set[str]:
    """Versions ListGuardrails reports for this guardrail id, every page."""
    found: set[str] = set()
    args = {"guardrailIdentifier": gid}
    while True:
        page = bedrock.list_guardrails(**args)
        found |= {g["version"] for g in page["guardrails"] if g["id"] == gid}
        if not page.get("nextToken"):
            return found
        args["nextToken"] = page["nextToken"]


def _wait_version_gone(bedrock, gid: str, version: str, budget_s: float = 90.0) -> None:
    """Poll the pinned read of ``version`` until it answers not found."""
    end = time.monotonic() + budget_s
    st = None
    while time.monotonic() < end:
        try:
            st = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=version)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"version {version} still read {st!r} {budget_s}s after its delete")


def _discard(bedrock, gid: str) -> None:
    """Delete the guardrail, retrying a bounded number of times while it is busy."""
    for attempt in range(8):
        try:
            bedrock.delete_guardrail(guardrailIdentifier=gid)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return
            # A version still deleting holds the guardrail busy; wait it out, then delete once more.
            if err["Message"] != "This guardrail can't be modified at this time." or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 10))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A guardrail's version counter never goes back: after its newest version 2 is deleted,
    the next CreateGuardrailVersion publishes version 3, not 2 again.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-versions-create.html
    """
    bedrock = ctx.client("bedrock")
    gid = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grnum-"),
        blockedInputMessaging="Not able to accept that input.",
        blockedOutputsMessaging="Not able to give that output.",
        wordPolicyConfig={"wordsConfig": [{"text": "lungwort"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _discard(bedrock, g))
    _draft_ready(bedrock, gid)

    published = []
    for _ in range(2):
        published.append(bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"])
        _draft_ready(bedrock, gid)
    assert published == ["1", "2"], f"the first two publishes returned {published!r}"

    bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="2")
    _wait_version_gone(bedrock, gid, "2")

    after = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    _draft_ready(bedrock, gid)
    assert after == "3", f"the publish after deleting version 2 returned {after!r}, expected '3'"

    listed = _converge(lambda: _versions_now(bedrock, gid), {"DRAFT", "1", "3"})
    assert listed == {"DRAFT", "1", "3"}, f"ListGuardrails reported versions {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
