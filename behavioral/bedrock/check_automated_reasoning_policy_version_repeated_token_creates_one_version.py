"""automated-reasoning-policy-version-repeated-token-creates-one-version."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-version-repeated-token-creates-one-version"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "rules": [],
    "variables": [
        {"name": "isMember", "type": "BOOL", "description": "Whether the caller holds a membership."}
    ],
}


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _numbered_versions(br, base_arn: str) -> dict:
    """Map version number to versioned ARN for every non-draft version of one policy."""
    found: dict = {}
    kwargs = {"policyArn": base_arn, "maxResults": 50}
    while True:
        page = br.list_automated_reasoning_policies(**kwargs)
        for s in page["automatedReasoningPolicySummaries"]:
            if s["version"] != "DRAFT":
                found.setdefault(s["version"], []).append(s["policyArn"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAutomatedReasoningPolicyVersion sent twice with one client token answers the same
    version both times and leaves one version; a fresh token then makes the next version.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateAutomatedReasoningPolicyVersion.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-arver-tok-")

    created = br.create_automated_reasoning_policy(
        name=name,
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    base_arn = created["policyArn"]
    ctx.on_cleanup(_gone_ok(
        lambda a=base_arn: br.delete_automated_reasoning_policy(policyArn=a, force=True),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}:automated-reasoning-policy/[a-z0-9]{{12}}",
        base_arn,
    ), f"the new policy's ARN is not an unversioned automated-reasoning-policy ARN: {len(base_arn)} chars"
    digest = created["definitionHash"]
    assert re.fullmatch(r"[0-9a-z]{128}", digest), (
        f"the definition hash is not 128 lowercase alphanumerics: {len(digest)} chars"
    )

    token = f"ver-{uuid.uuid4().hex}"
    first = br.create_automated_reasoning_policy_version(
        policyArn=base_arn, lastUpdatedDefinitionHash=digest, clientRequestToken=token
    )
    first.pop("ResponseMetadata", None)
    assert first["version"] == "1", f"the first version of a new policy is {first['version']!r}, not '1'"
    assert first["policyArn"] == f"{base_arn}:1", (
        f"the versioned ARN is not the base ARN with ':1': shape {len(first['policyArn'])} chars"
    )
    assert first["definitionHash"] == digest, "the version does not carry the definition hash it snapshots"

    again = br.create_automated_reasoning_policy_version(
        policyArn=base_arn, lastUpdatedDefinitionHash=digest, clientRequestToken=token
    )
    again.pop("ResponseMetadata", None)
    assert again["version"] == first["version"], (
        f"a repeated token answered version {again['version']!r}, the first call made {first['version']!r}"
    )
    assert again["policyArn"] == first["policyArn"], "a repeated token answered a different versioned ARN"
    assert again["definitionHash"] == first["definitionHash"], "a repeated token answered another hash"
    assert again["createdAt"] == first["createdAt"], (
        f"a repeated token answered createdAt {again['createdAt']!r}, not {first['createdAt']!r}"
    )

    listed = _numbered_versions(br, base_arn)
    assert listed == {"1": [first["policyArn"]]}, (
        f"after two calls with one token the policy lists versions {sorted(listed)!r}, expected ['1']"
    )

    fresh = br.create_automated_reasoning_policy_version(
        policyArn=base_arn, lastUpdatedDefinitionHash=digest, clientRequestToken=f"ver-{uuid.uuid4().hex}"
    )
    assert fresh["version"] == "2", f"a new token made version {fresh['version']!r}, expected '2'"
    assert re.fullmatch(re.escape(base_arn) + r":2", fresh["policyArn"]), "the second version's ARN is not ':2'"

    listed = _numbered_versions(br, base_arn)
    assert sorted(listed) == ["1", "2"] and all(len(v) == 1 for v in listed.values()), (
        f"after a fresh token the policy lists versions {sorted(listed)!r} with counts "
        f"{[len(v) for v in listed.values()]!r}, expected one each of 1 and 2"
    )

    snapshot = br.get_automated_reasoning_policy(policyArn=first["policyArn"])
    assert snapshot["version"] == "1" and snapshot["definitionHash"] == digest, (
        f"version 1 reads version {snapshot['version']!r} with a different hash or number"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
