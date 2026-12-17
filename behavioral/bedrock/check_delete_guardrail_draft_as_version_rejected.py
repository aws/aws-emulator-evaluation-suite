"""delete-guardrail-draft-as-version-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-guardrail-draft-as-version-rejected"
GROUP = "guardrail-versions"
SERVICES = ["bedrock"]


def _await_ready(bedrock, gid: str, budget_s: float = 120.0) -> None:
    """Block until GetGuardrail on the draft says READY, or fail."""
    end = time.monotonic() + budget_s
    st = None
    while time.monotonic() < end:
        st = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if st == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"guardrail draft still {st!r} after {budget_s}s")


def _rejection(fn) -> tuple[str, str]:
    """Run ``fn`` expecting a ClientError; return its code and message."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"no refusal; the service returned {res!r}")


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


def _delete_if_there(bedrock, gid: str) -> None:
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
    """The working draft is not a deletable version: DeleteGuardrail with guardrailVersion DRAFT
    fails the numeric version pattern and leaves the guardrail intact, while version 1 deletes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    gid = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grdraft-"),
        blockedInputMessaging="This prompt was stopped.",
        blockedOutputsMessaging="This reply was stopped.",
        wordPolicyConfig={"wordsConfig": [{"text": "sneezewort"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _delete_if_there(bedrock, g))
    _await_ready(bedrock, gid)
    first = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    assert first == "1", f"the first published version was {first!r}"
    _await_ready(bedrock, gid)

    got = _rejection(lambda: bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT"))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'DRAFT' at 'guardrailVersion' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [1-9][0-9]{0,7}",
    )
    assert got == want, f"guardrailVersion DRAFT gave {got!r}, expected {want!r}"

    draft = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert (draft["version"], draft["status"]) == ("DRAFT", "READY"), (
        f"after the refused delete the draft read {(draft['version'], draft['status'])!r}"
    )
    words = [w["text"] for w in draft["wordPolicy"]["words"]]
    assert words == ["sneezewort"], f"the draft word policy became {words!r}"

    done = bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion="1")
    status = done["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"deleting version 1 answered HTTP {status!r}, expected 202"

    gone = _gone_after(lambda: bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="1"))
    want_gone = ("ResourceNotFoundException", "This guardrail does not exist.")
    assert gone == want_gone, f"reading deleted version 1 gave {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
