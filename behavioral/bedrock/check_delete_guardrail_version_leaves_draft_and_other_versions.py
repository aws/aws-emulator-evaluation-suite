"""delete-guardrail-version-leaves-draft-and-other-versions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-guardrail-version-leaves-draft-and-other-versions"
GROUP = "guardrail-versions"
SERVICES = ["bedrock"]

_GONE = "ResourceNotFoundException"


def _settled(bedrock, gid: str, budget_s: float = 120.0) -> None:
    """Poll the working draft until it is READY again after a create or a version."""
    end = time.monotonic() + budget_s
    status = None
    while time.monotonic() < end:
        status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if status == "READY":
            return
        time.sleep(2)
    raise AssertionError(f"guardrail draft never returned to READY; last status {status!r}")


def _converge(read, want: set[str], budget_s: float = 60.0) -> set[str]:
    """Re-read a listing until it equals ``want`` or the budget ends; return the last read."""
    end = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > end:
            return got
        time.sleep(2)


def _version_set(bedrock, gid: str) -> set[str]:
    """Every version ListGuardrails reports for one guardrail id, all pages."""
    seen: set[str] = set()
    kwargs = {"guardrailIdentifier": gid}
    while True:
        page = bedrock.list_guardrails(**kwargs)
        seen |= {g["version"] for g in page["guardrails"] if g["id"] == gid}
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


def _until_gone(read, budget_s: float = 90.0) -> tuple[str, str]:
    """Poll ``read`` until it is refused; a deleted version reads DELETING for a while first."""
    end = time.monotonic() + budget_s
    last = None
    while time.monotonic() < end:
        try:
            last = read()["status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(2)
    raise AssertionError(f"the deleted version still read back after {budget_s}s, status {last!r}")


def _drop_guardrail(bedrock, gid: str) -> None:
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
    """DeleteGuardrail naming guardrailVersion removes that one numbered version: it then reads
    as not found, while the working draft and the other published version stay readable.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    made = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grver-"),
        description="sim2real version-scoped delete",
        blockedInputMessaging="That request is not allowed here.",
        blockedOutputsMessaging="That answer is not allowed here.",
        wordPolicyConfig={"wordsConfig": [{"text": "plumbago"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = made["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _drop_guardrail(bedrock, g))
    _settled(bedrock, gid)

    first = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    _settled(bedrock, gid)
    second = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    _settled(bedrock, gid)
    assert (first, second) == ("1", "2"), f"published versions were {(first, second)!r}"
    listed = _version_set(bedrock, gid)
    assert listed == {"DRAFT", "1", "2"}, f"before the delete ListGuardrails gave {sorted(listed)!r}"

    resp = bedrock.delete_guardrail(guardrailIdentifier=gid, guardrailVersion=first)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"a version delete answered HTTP {status!r}, expected 202"

    got = _until_gone(lambda: bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=first))
    want = (_GONE, "This guardrail does not exist.")
    assert got == want, f"reading the deleted version 1 gave {got!r}, expected {want!r}"

    kept = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=second)
    assert kept["version"] == "2", f"version 2 read back as {kept['version']!r}"
    words = [w["text"] for w in kept["wordPolicy"]["words"]]
    assert words == ["plumbago"], f"version 2 word policy became {words!r}"
    draft = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert draft["version"] == "DRAFT", f"the versionless read returned {draft['version']!r}"

    listed = _converge(lambda: _version_set(bedrock, gid), {"DRAFT", "2"})
    assert listed == {"DRAFT", "2"}, f"after deleting version 1 ListGuardrails gave {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
