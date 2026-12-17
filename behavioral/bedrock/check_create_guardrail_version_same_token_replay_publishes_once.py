"""create-guardrail-version-same-token-replay-publishes-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-version-same-token-replay-publishes-once"
GROUP = "idempotency"
SERVICES = ["bedrock"]


def _gone_ok(undo):
    """Run a delete; only the guardrail's own not-found code counts as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _until_ready(br, gid: str, ctx, version: str | None = None) -> dict:
    """Poll GetGuardrail for one version until it leaves its in-progress states."""
    kwargs = {"guardrailIdentifier": gid}
    if version is not None:
        kwargs["guardrailVersion"] = version
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 60))
    while True:
        got = br.get_guardrail(**kwargs)
        if got["status"] not in ("CREATING", "VERSIONING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail {version or 'DRAFT'} still {got['status']!r} at the deadline")
        time.sleep(2)


def _versions(br, gid: str) -> list[str]:
    """Every version ListGuardrails reports for one guardrail, across all pages."""
    out = []
    for page in br.get_paginator("list_guardrails").paginate(guardrailIdentifier=gid):
        out += [g["version"] for g in page["guardrails"]]
    return out


def _versions_settle(br, gid: str, want: list[str], ctx) -> list[str]:
    """Poll the version listing until it equals ``want``; the listing may trail the publish."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        seen = sorted(_versions(br, gid))
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateGuardrailVersion with the same clientRequestToken returns the version the
    first call published and publishes no second one; a fresh token publishes the next number.
    """
    br = ctx.client("bedrock")
    created = br.create_guardrail(
        name=ctx.unique_name("sim2real-grver-idem-"),
        blockedInputMessaging="Request refused by policy.",
        blockedOutputsMessaging="Reply withheld by policy.",
        wordPolicyConfig={"wordsConfig": [{"text": "zephyrlattice"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = created["guardrailId"]
    ctx.on_cleanup(_gone_ok(lambda g=gid: br.delete_guardrail(guardrailIdentifier=g)))
    draft = _until_ready(br, gid, ctx)
    assert draft["status"] == "READY", f"the new guardrail's draft settled at {draft['status']!r}"

    token = ctx.unique_name("sim2real-grvtok-")
    first = br.create_guardrail_version(
        guardrailIdentifier=gid, description="first published version", clientRequestToken=token
    )
    assert (first["guardrailId"], first["version"]) == (gid, "1"), (
        f"the first publish returned id match/version {(first['guardrailId'] == gid, first['version'])!r}"
    )
    replay = br.create_guardrail_version(
        guardrailIdentifier=gid, description="first published version", clientRequestToken=token
    )
    assert (replay["guardrailId"], replay["version"]) == (gid, "1"), (
        f"the replayed publish returned id match/version "
        f"{(replay['guardrailId'] == gid, replay['version'])!r}, expected version '1'"
    )

    published = _until_ready(br, gid, ctx, "1")
    assert (published["status"], published["description"]) == ("READY", "first published version"), (
        f"version 1 reads status/description {(published['status'], published.get('description'))!r}"
    )
    seen = _versions_settle(br, gid, ["1", "DRAFT"], ctx)
    assert seen == ["1", "DRAFT"], f"after the replay the guardrail lists versions {seen!r}"

    second = br.create_guardrail_version(
        guardrailIdentifier=gid,
        description="second published version",
        clientRequestToken=ctx.unique_name("sim2real-grvtok2-"),
    )
    assert second["version"] == "2", f"a fresh token published version {second['version']!r}"
    _until_ready(br, gid, ctx, "2")
    seen = _versions_settle(br, gid, ["1", "2", "DRAFT"], ctx)
    assert seen == ["1", "2", "DRAFT"], f"after a fresh-token publish the guardrail lists {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
