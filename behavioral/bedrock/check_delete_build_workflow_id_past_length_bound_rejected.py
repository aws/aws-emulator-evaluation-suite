"""delete-build-workflow-id-past-length-bound-rejected."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-build-workflow-id-past-length-bound-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock"]

_WORKFLOW_ID = "b71f0e3c-2d94-4a65-8c1b-7e5f3a9d0c26"
_LAST_UPDATED = datetime(2026, 1, 15, 8, 30, tzinfo=timezone.utc)
_POLICY_ARN = re.compile(
    r"arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}"
)
_ID_PATTERN = "[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}"
_LENGTH_RULE = (
    "Value at 'buildWorkflowId' failed to satisfy constraint: "
    "Member must have length less than or equal to 36"
)
_PATTERN_RULE = (
    "Value at 'buildWorkflowId' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_ID_PATTERN}"
)
# AWS lists the two violations in either order from one call to the next.
_PAST_LENGTH_MESSAGES = {
    f"2 validation errors detected: {_LENGTH_RULE}; {_PATTERN_RULE}",
    f"2 validation errors detected: {_PATTERN_RULE}; {_LENGTH_RULE}",
}


def _refusal(fn):
    """(code, HTTP status, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(fn):
    """Run a delete; a policy that is already gone counts as deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a build workflow by a 37-character id is refused with its length and pattern
    violations, a 36-character id reaches the lookup and is not found, and a 2049-character policy
    ARN is refused as invalid; the policy itself stays readable."""
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-bwdlen-")
    created = bedrock.create_automated_reasoning_policy(
        name=name, tags=[{"key": "sim2real", "value": CHECK}]
    )
    policy_arn = created["policyArn"]
    ctx.on_cleanup(
        lambda arn=policy_arn: _gone_ok(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
        )
    )
    assert _POLICY_ARN.fullmatch(policy_arn), f"the new policy's ARN is malformed: {policy_arn!r}"

    policy = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
    assert (policy["name"], policy["version"]) == (name, "DRAFT"), (
        f"the new policy read back as {(policy['name'], policy['version'])!r}"
    )
    workflows = bedrock.list_automated_reasoning_policy_build_workflows(policyArn=policy_arn)
    assert workflows["automatedReasoningPolicyBuildWorkflowSummaries"] == [], (
        f"a fresh policy listed build workflows: {workflows!r}"
    )

    over = _refusal(
        lambda: bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=_WORKFLOW_ID + "-", lastUpdatedAt=_LAST_UPDATED
        )
    )
    assert over[:2] == ("ValidationException", 400), f"a 37-character id gave {over!r}"
    assert over[2] in _PAST_LENGTH_MESSAGES, f"a 37-character id gave message {over[2]!r}"

    at_bound = _refusal(
        lambda: bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=_WORKFLOW_ID, lastUpdatedAt=_LAST_UPDATED
        )
    )
    assert at_bound == ("ResourceNotFoundException", 404, "Build WorkflowExecution not found"), (
        f"a well-formed 36-character id of no workflow gave {at_bound!r}"
    )

    long_arn = _refusal(
        lambda: bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn="a" * 2049, buildWorkflowId=_WORKFLOW_ID, lastUpdatedAt=_LAST_UPDATED
        )
    )
    assert long_arn == ("ValidationException", 400, "The provided ARN is invalid."), (
        f"a 2049-character policy ARN gave {long_arn!r}"
    )

    after = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
    assert after["definitionHash"] == policy["definitionHash"], (
        f"refused deletes changed the policy definition hash to {after['definitionHash']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
