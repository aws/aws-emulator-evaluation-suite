"""reasoning-policy-version-tags-kept-apart-from-policy-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reasoning-policy-version-tags-kept-apart-from-policy-tags"
GROUP = "tagging"
SERVICES = ["bedrock"]

_FERRY = {
    "version": "1.0",
    "types": [],
    "variables": [
        {"name": "hasBoardingPass", "type": "BOOL", "description": "The passenger holds a boarding pass."},
        {"name": "mayBoard", "type": "BOOL", "description": "The passenger may board the ferry."},
    ],
    "rules": [{"id": "FERY00000001", "expression": "(=> hasBoardingPass mayBoard)"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_become(br, arn: str, want: dict, label: str) -> None:
    """Poll ListTagsForResource on ``arn`` until it reads exactly ``want``."""
    deadline = time.monotonic() + 60.0
    while True:
        got = {t["key"]: t["value"] for t in br.list_tags_for_resource(resourceARN=arn)["tags"]}
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} reads tags {got!r}, expected {want!r}")
        time.sleep(2.0)


def _tags_hold(br, arn: str, want: dict, label: str) -> None:
    """Read ListTagsForResource on ``arn`` six times over about 15 s; every read must be ``want``."""
    for attempt in range(6):
        if attempt:
            time.sleep(3.0)
        got = {t["key"]: t["value"] for t in br.list_tags_for_resource(resourceARN=arn)["tags"]}
        assert got == want, f"{label} reads tags {got!r} on read {attempt + 1}, expected {want!r}"


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy version carries the tags its create call gave it, apart from the policy's own:
    tagging the policy leaves the version's tags alone, and untagging the version leaves the policy's.
    """
    br = ctx.client("bedrock")

    policy = br.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-artag-"),
        policyDefinition=_FERRY,
        tags=[{"key": "sim2real", "value": CHECK}, {"key": "stage", "value": "draft"}],
    )
    base = policy["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=base: br.delete_automated_reasoning_policy(policyArn=a, force=True),
        "ResourceNotFoundException",
    ))
    versioned = br.create_automated_reasoning_policy_version(
        policyArn=base,
        lastUpdatedDefinitionHash=policy["definitionHash"],
        tags=[{"key": "sim2real", "value": CHECK}, {"key": "release", "value": "first"}],
    )["policyArn"]
    assert versioned == f"{base}:1", f"the first version's ARN is not the policy ARN + ':1' ({len(versioned)} chars)"

    _tags_become(br, base, {"sim2real": CHECK, "stage": "draft"}, "the policy")
    _tags_become(br, versioned, {"sim2real": CHECK, "release": "first"}, "version 1")

    br.tag_resource(resourceARN=base, tags=[{"key": "owner", "value": "harbour-desk"}])
    _tags_become(br, base, {"sim2real": CHECK, "stage": "draft", "owner": "harbour-desk"}, "the tagged policy")
    _tags_hold(br, versioned, {"sim2real": CHECK, "release": "first"}, "version 1 after tagging the policy")

    br.untag_resource(resourceARN=versioned, tagKeys=["release"])
    _tags_become(br, versioned, {"sim2real": CHECK}, "version 1 after its untag")
    _tags_hold(
        br, base, {"sim2real": CHECK, "stage": "draft", "owner": "harbour-desk"}, "the policy after untagging version 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
