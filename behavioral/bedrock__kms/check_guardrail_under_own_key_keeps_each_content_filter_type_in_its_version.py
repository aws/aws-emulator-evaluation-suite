"""guardrail-under-own-key-keeps-each-content-filter-type-in-its-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-under-own-key-keeps-each-content-filter-type-in-its-version"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

# One distinct (input, output) strength pair per category, so a filter read back under the wrong
# category is visible.
_STRENGTHS = {
    "SEXUAL": ("HIGH", "HIGH"),
    "VIOLENCE": ("MEDIUM", "LOW"),
    "HATE": ("LOW", "MEDIUM"),
    "INSULTS": ("HIGH", "NONE"),
    "MISCONDUCT": ("NONE", "HIGH"),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_guardrail(bedrock, gid: str) -> None:
    """Delete the guardrail and read until it is gone, so the key it uses outlives it."""
    bedrock.delete_guardrail(guardrailIdentifier=gid)
    deadline = time.monotonic() + 120
    while True:
        try:
            bedrock.get_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("guardrail still reads back 120 s after its delete")
        time.sleep(2)


def _read_when_settled(ctx, bedrock, gid: str, version: str) -> dict:
    """GetGuardrail for one version, polled until its status leaves CREATING/VERSIONING."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, left - 120.0))
    while True:
        got = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=version)
        if got["status"] not in ("CREATING", "UPDATING", "VERSIONING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail version {version!r} still {got['status']!r}")
        time.sleep(2)


def _filters(got: dict) -> dict:
    return {
        f["type"]: (f["inputStrength"], f["outputStrength"])
        for f in got.get("contentPolicy", {}).get("filters", [])
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A guardrail encrypted under a customer key takes a content filter for each of SEXUAL,
    VIOLENCE, HATE, INSULTS and MISCONDUCT, and its draft and published version both report every
    category at its own strengths and the key's ARN.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-content-filters.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateGuardrail.html
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")

    key = kms.create_key(
        Description="sim2real guardrail content filter key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    name = ctx.unique_name("sim2real-xsvc-gcat-")
    created = bedrock.create_guardrail(
        name=name,
        blockedInputMessaging="This request falls under a filtered category.",
        blockedOutputsMessaging="This answer falls under a filtered category.",
        contentPolicyConfig={
            "filtersConfig": [
                {"type": t, "inputStrength": i, "outputStrength": o}
                for t, (i, o) in _STRENGTHS.items()
            ]
        },
        kmsKeyId=key["Arn"],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = created["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: _drop_guardrail(bedrock, g), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"guardrailId {gid!r} is not a guardrail id"

    draft = _read_when_settled(ctx, bedrock, gid, "DRAFT")
    assert draft["status"] == "READY", f"draft settled as {draft['status']!r}, expected 'READY'"
    assert draft.get("kmsKeyArn") == key["Arn"], (
        "the draft does not report the customer key it was created under"
    )
    assert _filters(draft) == _STRENGTHS, f"draft filters {_filters(draft)!r}, expected {_STRENGTHS!r}"

    published = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
    assert published == "1", f"the first published version is {published!r}, expected '1'"
    snapshot = _read_when_settled(ctx, bedrock, gid, published)
    assert snapshot["status"] == "READY", (
        f"version 1 settled as {snapshot['status']!r}, expected 'READY'"
    )
    assert snapshot.get("kmsKeyArn") == key["Arn"], (
        "the published version does not report the guardrail's customer key"
    )
    assert _filters(snapshot) == _STRENGTHS, (
        f"version 1 filters {_filters(snapshot)!r}, expected {_STRENGTHS!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
