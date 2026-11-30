"""deploy-cfn-untag-of-a-cloudformation-system-tag-on-a-stack-secret-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deploy-cfn-untag-of-a-cloudformation-system-tag-on-a-stack-secret-rejected'
GROUP = 'deploy'
SERVICES = ['cloudformation', 'secretsmanager']

_SYSTEM_KEYS = (
    "aws:cloudformation:stack-name",
    "aws:cloudformation:stack-id",
    "aws:cloudformation:logical-id",
)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _stack_terminal(cfn, stack, budget_s):
    """The stack once its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not desc["StackStatus"].endswith("_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {desc['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _remove_stack_and_secret(cfn, sm, stack, secret_name):
    """Delete the stack, wait for DELETE_COMPLETE, then purge the secret if it still exists."""

    def undo() -> None:
        cfn.delete_stack(StackName=stack)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
        try:
            sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _tag_map(sm, secret_id):
    return {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=secret_id).get("Tags", [])}


def _tags_until(sm, secret_id, predicate, awaited, budget_s=60.0):
    """Poll DescribeSecret until ``predicate(tags)`` holds; raises naming ``awaited`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(sm, secret_id)
        if predicate(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeSecret did not show {awaited} within {budget_s}s: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The aws:cloudformation:* tags CloudFormation puts on a secret it creates cannot be removed
    through UntagResource, alone or batched with a user key, while a user stack tag can be.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/managing-secrets_tagging.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-resource-tags.html
    """
    cfn, sm = ctx.client("cloudformation"), ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-xsvc-systag-")
    secret_name = ctx.unique_name("sim2real-xsvc-systag-secret-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "StackSecret": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": secret_name, "SecretString": "stack-held-value"},
            }
        },
        "Outputs": {"SecretArn": {"Value": {"Ref": "StackSecret"}}},
    }
    ctx.on_cleanup(_remove_stack_and_secret(cfn, sm, stack, secret_name))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": "systag"}, {"Key": "team", "Value": "ledger"}],
    )
    desc = _stack_terminal(cfn, stack, budget_s=600.0)
    assert desc["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {desc['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    arn = {o["OutputKey"]: o["OutputValue"] for o in desc["Outputs"]}["SecretArn"]
    expected_system = {
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": desc["StackId"],
        "aws:cloudformation:logical-id": "StackSecret",
    }

    before = _tag_map(sm, arn)
    assert {k: before.get(k) for k in _SYSTEM_KEYS} == expected_system, (
        f"the secret's CloudFormation tags were {before!r}, expected {expected_system!r}"
    )
    assert before.get("team") == "ledger", f"the user stack tag is missing: {before!r}"

    for key in _SYSTEM_KEYS:
        got = _refusal(lambda key=key: sm.untag_resource(SecretId=arn, TagKeys=[key]))
        assert got == ("InvalidParameterException", f"You can't modify system tags. Tag key: '{key}'."), (
            f"UntagResource of {key!r} answered {got!r}"
        )

    mixed = _refusal(lambda: sm.untag_resource(
        SecretId=arn, TagKeys=["team", "aws:cloudformation:logical-id"]))
    assert mixed == (
        "InvalidParameterException",
        "You can't modify system tags. Tag key: 'aws:cloudformation:logical-id'.",
    ), f"UntagResource of a user key with a system key answered {mixed!r}"

    after_refusals = _tag_map(sm, arn)
    assert {k: after_refusals.get(k) for k in _SYSTEM_KEYS} == expected_system, (
        f"a refused UntagResource changed the CloudFormation tags: {after_refusals!r}"
    )
    assert after_refusals.get("team") == "ledger", (
        f"the refused mixed UntagResource removed the user key anyway: {after_refusals!r}"
    )

    sm.untag_resource(SecretId=arn, TagKeys=["team"])
    final = _tags_until(sm, arn, lambda t: "team" not in t, "the user stack tag 'team' removed")
    assert {k: final.get(k) for k in _SYSTEM_KEYS} == expected_system, (
        f"removing the user tag disturbed the CloudFormation tags: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
