"""deploy-resourcepolicy-malformed-document-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcepolicy-malformed-document-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]


def _wait_settled(cfn, stack_id: str, limit_s: float = 600.0) -> str:
    """Return the stack status once it ends in _COMPLETE or _FAILED."""
    until = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status.endswith("_COMPLETE") or status.endswith("_FAILED"):
            return status
        if time.monotonic() > until:
            raise AssertionError(f"stack lingered at {status!r} for {limit_s:.0f}s")
        time.sleep(3)


def _stack_gone(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _wait_settled(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _secret_gone(sm, name: str) -> None:
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stack_body(secret_name: str, effect: str, action: str) -> str:
    return json.dumps({
        "Resources": {
            "Cache": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": secret_name, "SecretString": "cache-text"},
            },
            "CachePolicy": {
                "Type": "AWS::SecretsManager::ResourcePolicy",
                "Properties": {
                    "SecretId": {"Ref": "Cache"},
                    "ResourcePolicy": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "SameAccount",
                            "Effect": effect,
                            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                            "Action": action,
                            "Resource": "*",
                        }],
                    },
                },
            },
        },
    })


def _actions(sm, secret: str) -> list:
    raw = sm.get_resource_policy(SecretId=secret)["ResourcePolicy"]
    return [(s["Effect"], s["Action"]) for s in json.loads(raw)["Statement"]]


def _policy_statuses(cfn, stack_id: str) -> list:
    """``ResourceStatus`` of each CachePolicy event, oldest first."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    events = [e for page in pages for e in page["StackEvents"]]
    return [e["ResourceStatus"] for e in reversed(events) if e["LogicalResourceId"] == "CachePolicy"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update giving an AWS::SecretsManager::ResourcePolicy a statement whose Effect is
    neither Allow nor Deny fails and rolls back, the secret keeps serving its prior policy, and
    the same update with Effect Allow then applies.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-xsvc-rpbad-")
    stack_name = ctx.unique_name("sim2real-xsvc-rpbad-")
    read = "secretsmanager:GetSecretValue"
    describe = "secretsmanager:DescribeSecret"

    ctx.on_cleanup(lambda: _secret_gone(sm, secret_name))
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_stack_body(secret_name, "Allow", read),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _stack_gone(cfn, stack_id))
    status = _wait_settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    secret_arn = sm.describe_secret(SecretId=secret_name)["ARN"]
    assert _actions(sm, secret_arn) == [("Allow", read)], "the created policy is not served"

    cfn.update_stack(StackName=stack_id, TemplateBody=_stack_body(secret_name, "Permit", describe))
    status = _wait_settled(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"an update with Effect 'Permit' ended {status!r}, expected UPDATE_ROLLBACK_COMPLETE"
    )
    statuses = _policy_statuses(cfn, stack_id)
    assert "UPDATE_FAILED" in statuses, f"CachePolicy events {statuses!r} hold no UPDATE_FAILED"
    kept = _actions(sm, secret_arn)
    assert kept == [("Allow", read)], f"the refused update left the secret serving {kept!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_stack_body(secret_name, "Allow", describe))
    status = _wait_settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the same update with Effect Allow ended {status!r}"
    stop = time.monotonic() + 60
    while _actions(sm, secret_arn) != [("Allow", describe)] and time.monotonic() < stop:
        time.sleep(3)
    applied = _actions(sm, secret_arn)
    assert applied == [("Allow", describe)], f"after the valid update the secret serves {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
