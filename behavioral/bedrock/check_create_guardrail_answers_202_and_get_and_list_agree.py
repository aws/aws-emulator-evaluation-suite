"""create-guardrail-answers-202-and-get-and-list-agree."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-answers-202-and-get-and-list-agree"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_SETTLE_S = 120.0
_LIST_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(bc, gid: str) -> dict:
    """GetGuardrail on the working version until its status leaves CREATING; raises at the deadline."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still CREATING after {_SETTLE_S:.0f}s")
        time.sleep(2)


def _listed(bc, gid: str) -> list[dict]:
    """ListGuardrails summaries for ``gid`` across all pages, polled until one shows.

    Raises at the deadline.
    """
    deadline = time.monotonic() + _LIST_S
    while True:
        rows = []
        for page in bc.get_paginator("list_guardrails").paginate(guardrailIdentifier=gid):
            rows.extend(g for g in page["guardrails"] if g["id"] == gid)
        if rows:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListGuardrails showed no summary for the new id after {_LIST_S:.0f}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGuardrail answers 202 with exactly createdAt, guardrailArn, guardrailId and version
    "DRAFT"; GetGuardrail and ListGuardrails then report the same identity and creation time.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateGuardrail.html
    """
    bc = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-gr202-")

    resp = bc.create_guardrail(
        name=name,
        description="denies questions about lunar mining",
        topicPolicyConfig={"topicsConfig": [{
            "name": "Lunar mining",
            "definition": "Questions about extracting minerals from the surface of the Moon.",
            "type": "DENY",
        }]},
        blockedInputMessaging="That prompt cannot be answered here.",
        blockedOutputsMessaging="That answer cannot be shown here.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = resp["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: bc.delete_guardrail(guardrailIdentifier=g),
                             "ResourceNotFoundException"))

    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"CreateGuardrail answered HTTP {status!r}, expected 202"
    body = sorted(k for k in resp if k != "ResponseMetadata")
    assert body == ["createdAt", "guardrailArn", "guardrailId", "version"], (
        f"CreateGuardrail body members were {body!r}"
    )
    assert resp["version"] == "DRAFT", f"a new guardrail's version was {resp['version']!r}"
    assert re.fullmatch(r"[a-z0-9]+", gid) and len(gid) <= 64, (
        f"guardrailId has the wrong shape (length {len(gid)})"
    )
    arn_re = rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}:guardrail/{gid}"
    assert re.fullmatch(arn_re, resp["guardrailArn"]), (
        "guardrailArn does not name this account, Region and the returned guardrailId"
    )

    got = _settled(bc, gid)
    assert got["status"] == "READY", f"the new guardrail settled in status {got['status']!r}"
    assert got["version"] == "DRAFT", f"GetGuardrail reported version {got['version']!r}"
    assert got["name"] == name, "GetGuardrail reported a different name than was created"
    assert got["guardrailArn"] == resp["guardrailArn"], "GetGuardrail reported a different ARN"
    assert got["guardrailId"] == gid, "GetGuardrail reported a different guardrailId"
    assert got["createdAt"] == resp["createdAt"], (
        f"GetGuardrail createdAt {got['createdAt']!r} differs from the create answer "
        f"{resp['createdAt']!r}"
    )

    rows = _listed(bc, gid)
    assert len(rows) == 1, f"ListGuardrails for the new id gave {len(rows)} summaries"
    row = rows[0]
    assert (row["arn"], row["version"], row["name"]) == (resp["guardrailArn"], "DRAFT", name), (
        f"ListGuardrails summary disagrees: version {row['version']!r}, "
        f"name matches {row['name'] == name}, arn matches {row['arn'] == resp['guardrailArn']}"
    )
    assert row["createdAt"] == resp["createdAt"], (
        f"ListGuardrails createdAt {row['createdAt']!r} differs from {resp['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
