"""create-guardrail-version-replayed-client-token-publishes-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-version-replayed-client-token-publishes-once"
GROUP = "idempotency"
SERVICES = ["bedrock"]


def _delete_guardrail(bedrock, guardrail_id: str) -> None:
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _versions(bedrock, guardrail_id: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"guardrailIdentifier": guardrail_id, "maxResults": 20}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_guardrails(**kwargs)
        found += [g["version"] for g in page["guardrails"]]
        token = page.get("nextToken")
        if not token:
            return sorted(found)


def _settled_versions(bedrock, guardrail_id: str, want: list) -> list:
    """Poll the version listing until it equals ``want``; return the last listing either way."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = _versions(bedrock, guardrail_id)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateGuardrailVersion with its client token returns the version it published and
    publishes nothing more, while a new token publishes the next version.
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gverreplay-"),
        wordPolicyConfig={"wordsConfig": [{"text": "pineapple"}]},
        blockedInputMessaging="That request is blocked.",
        blockedOutputsMessaging="That answer is blocked.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = created["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _delete_guardrail(bedrock, g))

    token = ctx.unique_name("sim2real-token-")
    first = bedrock.create_guardrail_version(
        guardrailIdentifier=gid, description="first publish", clientRequestToken=token
    )
    assert first["version"] == "1", f"the first publish was numbered {first['version']!r}"
    again = bedrock.create_guardrail_version(
        guardrailIdentifier=gid, description="first publish", clientRequestToken=token
    )
    assert (again["guardrailId"] == gid, again["version"]) == (True, "1"), (
        f"the replay answered version {again['version']!r}, "
        f"{'same' if again['guardrailId'] == gid else 'another'} guardrail"
    )
    seen = _settled_versions(bedrock, gid, ["1", "DRAFT"])
    assert seen == ["1", "DRAFT"], f"after the replay the guardrail listed versions {seen!r}"

    second = bedrock.create_guardrail_version(
        guardrailIdentifier=gid, description="second publish",
        clientRequestToken=ctx.unique_name("sim2real-token-"),
    )
    assert second["version"] == "2", f"a new token published version {second['version']!r}"
    seen = _settled_versions(bedrock, gid, ["1", "2", "DRAFT"])
    assert seen == ["1", "2", "DRAFT"], f"after a new token the guardrail listed {seen!r}"

    v1 = bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="1")
    assert (v1["version"], v1["description"]) == ("1", "first publish"), (
        f"version 1 read back as {(v1['version'], v1['description'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
