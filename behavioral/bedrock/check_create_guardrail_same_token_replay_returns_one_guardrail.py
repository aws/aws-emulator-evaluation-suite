"""create-guardrail-same-token-replay-returns-one-guardrail."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-same-token-replay-returns-one-guardrail"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_BLOCKED_IN = "This prompt cannot be processed."
_BLOCKED_OUT = "This answer cannot be returned."


def _gone_ok(undo):
    """Run a delete; only the guardrail's own not-found code counts as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _drafts_named(br, name: str) -> list[dict]:
    """Every ListGuardrails summary (DRAFT rows) whose name is ``name``, across all pages."""
    rows = []
    for page in br.get_paginator("list_guardrails").paginate():
        rows += [g for g in page["guardrails"] if g["name"] == name]
    return rows


def _settled(br, gid: str, ctx) -> dict:
    """Poll GetGuardrail until the DRAFT leaves CREATING; a READY or FAILED draft returns."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60))
    while True:
        got = br.get_guardrail(guardrailIdentifier=gid)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail draft still CREATING at the deadline: {got['status']!r}")
        time.sleep(2)


def _listed_once(br, name: str, ctx) -> list[dict]:
    """Poll ListGuardrails until ``name`` appears; the listing may trail the create."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        rows = _drafts_named(br, name)
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateGuardrail with the same clientRequestToken and parameters returns the first
    guardrail's id and ARN and makes no second guardrail; a fresh token makes a new one.
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-gr-idem-")
    token = ctx.unique_name("sim2real-grtok-")
    request = dict(
        name=name,
        description="Guardrail created twice with one client token.",
        blockedInputMessaging=_BLOCKED_IN,
        blockedOutputsMessaging=_BLOCKED_OUT,
        wordPolicyConfig={"wordsConfig": [{"text": "quarkfeather"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
        clientRequestToken=token,
    )

    first = br.create_guardrail(**request)
    gid = first["guardrailId"]
    ctx.on_cleanup(_gone_ok(lambda g=gid: br.delete_guardrail(guardrailIdentifier=g)))
    assert first["version"] == "DRAFT", f"CreateGuardrail returned version {first['version']!r}"

    replay = br.create_guardrail(**request)
    if replay["guardrailId"] != gid:
        ctx.on_cleanup(
            _gone_ok(lambda g=replay["guardrailId"]: br.delete_guardrail(guardrailIdentifier=g))
        )
    got = (replay["guardrailId"], replay["guardrailArn"], replay["version"])
    want = (gid, first["guardrailArn"], "DRAFT")
    assert got == want, f"the replayed create returned id/arn/version {got!r}, expected {want!r}"

    draft = _settled(br, gid, ctx)
    assert (draft["name"], draft["status"]) == (name, "READY"), (
        f"GetGuardrail on the created id gave name/status {(draft['name'], draft['status'])!r}"
    )
    rows = _listed_once(br, name, ctx)
    assert [r["id"] for r in rows] == [gid], (
        f"ListGuardrails holds {len(rows)} guardrail(s) named after the replayed create; "
        f"ids match the first: {[r['id'] == gid for r in rows]!r}"
    )

    other_name = ctx.unique_name("sim2real-gr-idem2-")
    fresh = br.create_guardrail(
        **dict(request, name=other_name, clientRequestToken=ctx.unique_name("sim2real-grtok2-"))
    )
    ctx.on_cleanup(_gone_ok(lambda g=fresh["guardrailId"]: br.delete_guardrail(guardrailIdentifier=g)))
    assert fresh["guardrailId"] != gid, "a create with a fresh token returned the first guardrail's id"
    fresh_rows = _listed_once(br, other_name, ctx)
    assert [r["id"] for r in fresh_rows] == [fresh["guardrailId"]], (
        f"ListGuardrails holds {len(fresh_rows)} guardrail(s) under the fresh-token name"
    )
    assert [r["id"] for r in _drafts_named(br, name)] == [gid], (
        "the fresh-token create changed what lists under the first guardrail's name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
