"""delete-guardrail-unpublished-version-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-guardrail-unpublished-version-rejected"
GROUP = "guardrail-versions"
SERVICES = ["bedrock"]


def _ready(bedrock, gid: str, budget_s: float = 120.0) -> None:
    """Wait for the working draft to report READY."""
    end = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < end:
        seen = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if seen == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"guardrail not READY after {budget_s}s (last {seen!r})")


def _err(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets as (code, message); an accepted call raises."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {resp!r}")


def _gone_after(read, budget_s: float = 90.0) -> tuple[str, str]:
    """Poll ``read`` until it is refused; a deleted version reads DELETING before it goes."""
    end = time.monotonic() + budget_s
    last = None
    while time.monotonic() < end:
        try:
            last = read()["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(2)
    raise AssertionError(f"version 1 still read {last!r} {budget_s}s after its delete")


def _cleanup_guardrail(bedrock, gid: str) -> None:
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteGuardrail naming a version number the guardrail never published is refused as not
    found and removes nothing; the same delete naming the published version 1 succeeds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    gid = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grnover-"),
        blockedInputMessaging="Blocked on the way in.",
        blockedOutputsMessaging="Blocked on the way out.",
        wordPolicyConfig={"wordsConfig": [{"text": "bladderwrack"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _cleanup_guardrail(bedrock, g))
    _ready(bedrock, gid)
    published = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    _ready(bedrock, gid)
    assert published == "1", f"the first published version was {published!r}"

    got = _err(lambda: bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="2"))
    want = ("ResourceNotFoundException", "This guardrail version does not exist.")
    assert got == want, f"deleting never-published version 2 gave {got!r}, expected {want!r}"

    still = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="1")
    assert (still["version"], still["status"]) == ("1", "READY"), (
        f"after the refused delete version 1 read {(still['version'], still['status'])!r}"
    )
    draft = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert draft["status"] == "READY", f"after the refused delete the draft was {draft['status']!r}"

    ok = bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="1")
    code = ok["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 202, f"deleting published version 1 answered HTTP {code!r}, expected 202"

    gone = _gone_after(lambda: bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="1"))
    want_gone = ("ResourceNotFoundException", "This guardrail does not exist.")
    assert gone == want_gone, f"reading deleted version 1 gave {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
