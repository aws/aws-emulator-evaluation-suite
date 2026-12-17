"""delete-guardrail-without-version-removes-published-versions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-guardrail-without-version-removes-published-versions"
GROUP = "guardrail-versions"
SERVICES = ["bedrock"]

_MISSING = "ResourceNotFoundException"


def _wait_ready(bedrock, gid: str, budget_s: float = 120.0) -> None:
    """The draft is READY again once a create or a version publish has settled."""
    end = time.monotonic() + budget_s
    state = None
    while time.monotonic() < end:
        state = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if state == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"draft stayed {state!r} for {budget_s}s instead of READY")


def _first_refusal(read, budget_s: float = 90.0) -> tuple[str, str]:
    """Read until the read is refused, returning (code, message); DELETING precedes the refusal."""
    end = time.monotonic() + budget_s
    state = None
    while time.monotonic() < end:
        try:
            state = read()["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(2)
    raise AssertionError(f"still readable {budget_s}s after the delete, status {state!r}")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of what ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {out!r}")


def _remove(bedrock, gid: str) -> None:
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteGuardrail with no guardrailVersion deletes the guardrail and every published version:
    a pinned read of each of its two versions answers not found, and no new version can be
    published on it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-delete.html
    """
    bedrock = ctx.client("bedrock")
    gid = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grall-"),
        blockedInputMessaging="Input refused by policy.",
        blockedOutputsMessaging="Output refused by policy.",
        wordPolicyConfig={"wordsConfig": [{"text": "quillwort"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _remove(bedrock, g))
    _wait_ready(bedrock, gid)
    versions = []
    for _ in range(2):
        versions.append(bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"])
        _wait_ready(bedrock, gid)
    assert versions == ["1", "2"], f"two publishes minted {versions!r}, expected ['1', '2']"

    for version in versions:
        pinned = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=version)
        assert (pinned["version"], pinned["status"]) == (version, "READY"), (
            f"published version {version} read as {(pinned['version'], pinned['status'])!r}"
        )

    status = bedrock.delete_guardrail(guardrailIdentifier=gid)["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"deleting the whole guardrail answered HTTP {status!r}, expected 202"

    gone = (_MISSING, "This guardrail does not exist.")
    draft = _first_refusal(lambda: bedrock.get_guardrail(guardrailIdentifier=gid))
    assert draft == gone, f"the deleted guardrail's draft read gave {draft!r}, expected {gone!r}"
    for version in versions:
        got = _refused(
            lambda v=version: bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=v)
        )
        assert got == gone, f"version {version} of the deleted guardrail gave {got!r}, not {gone!r}"

    publish = _refused(lambda: bedrock.create_guardrail_version(guardrailIdentifier=gid))
    assert publish == gone, f"publishing on the deleted guardrail gave {publish!r}, expected {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
