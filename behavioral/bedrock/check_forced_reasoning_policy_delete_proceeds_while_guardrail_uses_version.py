"""forced-reasoning-policy-delete-proceeds-while-guardrail-uses-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forced-reasoning-policy-delete-proceeds-while-guardrail-uses-version"
GROUP = "dependency"
SERVICES = ["bedrock"]

_GEO = {"us": "us", "eu": "eu", "ap": "apac"}

_LIBRARY = {
    "version": "1.0",
    "types": [],
    "variables": [
        {"name": "cardExpired", "type": "BOOL", "description": "The reader's library card has expired."},
        {"name": "mayBorrow", "type": "BOOL", "description": "The reader may borrow a book."},
    ],
    "rules": [{"id": "LIBR00000001", "expression": "(=> cardExpired (not mayBorrow))"}],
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("expected a refusal, but the call succeeded")


def _profile(region: str) -> str:
    """The system guardrail profile of the Region's geography."""
    geo = _GEO.get(region.split("-")[0])
    assert geo, f"no guardrail profile geography for Region {region!r}"
    return f"{geo}.guardrail.v1:0"


def _delete_guardrail(br, guardrail_id: str) -> None:
    """Delete the guardrail and wait until reads find it gone."""
    br.delete_guardrail(guardrailIdentifier=guardrail_id)
    deadline = time.monotonic() + 45.0
    while True:
        try:
            br.get_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted guardrail still reads after 45 s")
        time.sleep(2.0)


def _settled(br, guardrail_id: str) -> dict:
    """The guardrail's DRAFT once it has left CREATING."""
    deadline = time.monotonic() + 120.0
    while True:
        got = br.get_guardrail(guardrailIdentifier=guardrail_id)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError("the guardrail stayed CREATING for 120 s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A forced delete of an Automated Reasoning policy succeeds while a guardrail uses one of its
    versions: the policy and that version read not-found, and the guardrail keeps naming the version.
    """
    br = ctx.client("bedrock")
    marker = [{"key": "sim2real", "value": CHECK}]

    policy = br.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-ardep-pol-"), policyDefinition=_LIBRARY, tags=marker
    )
    base = policy["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=base: br.delete_automated_reasoning_policy(policyArn=a, force=True),
        "ResourceNotFoundException",
    ))
    versioned = br.create_automated_reasoning_policy_version(
        policyArn=base, lastUpdatedDefinitionHash=policy["definitionHash"], tags=marker
    )["policyArn"]
    assert versioned == f"{base}:1", f"the first version's ARN is not the policy ARN + ':1' ({len(versioned)} chars)"
    for arn, want in ((base, "DRAFT"), (versioned, "1")):
        read = br.get_automated_reasoning_policy(policyArn=arn)
        assert (read["policyArn"], read["version"]) == (arn, want), (
            f"before the delete, the read of version {want!r} answered version {read['version']!r}"
        )

    made = br.create_guardrail(
        name=ctx.unique_name("sim2real-ardep-gr-"),
        blockedInputMessaging="Borrowing questions outside the policy are blocked.",
        blockedOutputsMessaging="Borrowing answers outside the policy are blocked.",
        automatedReasoningPolicyConfig={"policies": [versioned]},
        crossRegionConfig={"guardrailProfileIdentifier": _profile(ctx.region)},
        tags=marker,
    )
    guardrail_id = made["guardrailId"]
    ctx.on_cleanup(_teardown(
        lambda g=guardrail_id: _delete_guardrail(br, g), "ResourceNotFoundException"
    ))
    draft = _settled(br, guardrail_id)
    assert draft["status"] == "READY", f"the guardrail settled {draft['status']!r}, expected 'READY'"
    assert draft["automatedReasoningPolicy"]["policies"] == [versioned], (
        f"the guardrail reads policies {draft['automatedReasoningPolicy']['policies']!r}"
    )

    br.delete_automated_reasoning_policy(policyArn=base, force=True)
    for arn, label in ((base, "the policy"), (versioned, "version 1")):
        got = _refusal(lambda a=arn: br.get_automated_reasoning_policy(policyArn=a))
        expected = ("ResourceNotFoundException", "Policy does not exist")
        assert got == expected, f"{label} after the forced delete: expected {expected!r}, got {got!r}"

    after = br.get_guardrail(guardrailIdentifier=guardrail_id)
    assert after["automatedReasoningPolicy"]["policies"] == [versioned], (
        f"after the policy delete the guardrail reads {len(after['automatedReasoningPolicy']['policies'])} "
        "policy reference(s), expected the deleted version still named"
    )
    assert after["status"] == "READY", f"after the policy delete the guardrail reads {after['status']!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
