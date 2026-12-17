"""guardrail-version-description-kept-per-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-version-description-kept-per-version"
GROUP = "guardrail-versioning"
SERVICES = ["bedrock"]

_DRAFT_TEXT = "working copy for the kiosk"
_V1_TEXT = "kiosk release one"


def _drop_guardrail(bedrock, gid) -> None:
    try:
        bedrock.delete_guardrail(guardrailIdentifier=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _deadline(ctx) -> float:
    left = ctx.time_left()
    return time.monotonic() + (240.0 if left is None else left) - 20.0


def _ready(ctx, bedrock, gid, version):
    """GetGuardrail of ``version`` once it leaves its transitional states."""
    stop = _deadline(ctx)
    while True:
        seen = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion=version)
        if seen["status"] in ("READY", "FAILED") or time.monotonic() > stop:
            break
        time.sleep(2)
    assert seen["status"] == "READY", f"guardrail version {version} ended {seen['status']!r}"
    return seen


def _listed_descriptions(bedrock, gid) -> dict:
    """Version -> description (None when absent) as ListGuardrails reports this guardrail."""
    found = {}
    for page in bedrock.get_paginator("list_guardrails").paginate(guardrailIdentifier=gid):
        for g in page["guardrails"]:
            found[g["version"]] = g.get("description")
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGuardrailVersion's optional description belongs to the version it makes: the DRAFT
    keeps its own, and a version made without one has no description at all.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateGuardrailVersion.html
    """
    bedrock = ctx.client("bedrock")
    gid = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gvdesc-"),
        description=_DRAFT_TEXT,
        wordPolicyConfig={"wordsConfig": [{"text": "quokka"}]},
        blockedInputMessaging="That word is not allowed here.",
        blockedOutputsMessaging="That answer is not allowed here.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda: _drop_guardrail(bedrock, gid))
    _ready(ctx, bedrock, gid, "DRAFT")

    first = bedrock.create_guardrail_version(guardrailIdentifier=gid, description=_V1_TEXT)
    assert first["version"] == "1", f"first version is {first['version']!r}, expected '1'"
    v1 = _ready(ctx, bedrock, gid, "1")
    second = bedrock.create_guardrail_version(guardrailIdentifier=gid)
    assert second["version"] == "2", f"second version is {second['version']!r}, expected '2'"
    v2 = _ready(ctx, bedrock, gid, "2")
    draft = _ready(ctx, bedrock, gid, "DRAFT")

    got = {"DRAFT": draft.get("description"), "1": v1.get("description"), "2": v2.get("description")}
    want = {"DRAFT": _DRAFT_TEXT, "1": _V1_TEXT, "2": None}
    assert got == want, f"GetGuardrail descriptions {got!r}, expected {want!r}"

    stop = _deadline(ctx)
    while True:
        listed = _listed_descriptions(bedrock, gid)
        if set(want) <= set(listed) or time.monotonic() > stop:
            break
        time.sleep(2)
    assert {k: listed.get(k) for k in want} == want, f"ListGuardrails descriptions {listed!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
