"""deploy-resourcepolicy-template-set-id-is-ignored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcepolicy-template-set-id-is-ignored"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_CHOSEN_ID = "identifier-picked-by-the-template"


def _final_status(cfn, stack_id: str, limit_s: float = 600.0) -> str:
    """Poll until the stack status ends in _COMPLETE or _FAILED and return it."""
    cutoff = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status.endswith("_COMPLETE") or status.endswith("_FAILED"):
            return status
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack held {status!r} beyond {limit_s:.0f}s")
        time.sleep(3)


def _tear_down_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _final_status(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _erase_secret(sm, name: str) -> None:
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _doc(secret_name: str, action: str, with_id: bool) -> str:
    props = {
        "SecretId": {"Ref": "Locker"},
        "ResourcePolicy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "AccountScoped",
                "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": action,
                "Resource": "*",
            }],
        },
    }
    if with_id:
        props["Id"] = _CHOSEN_ID
    return json.dumps({
        "Resources": {
            "Locker": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": secret_name, "SecretString": "locker-text"},
            },
            "LockerPolicy": {"Type": "AWS::SecretsManager::ResourcePolicy", "Properties": props},
        },
        "Outputs": {"PolicyId": {"Value": {"Fn::GetAtt": ["LockerPolicy", "Id"]}}},
    })


def _served_actions(sm, secret: str) -> list:
    raw = sm.get_resource_policy(SecretId=secret)["ResourcePolicy"]
    return [s["Action"] for s in json.loads(raw)["Statement"]]


def _policy_id_output(cfn, stack_id: str) -> str:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    return {o["OutputKey"]: o["OutputValue"] for o in outs}["PolicyId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The Id of an AWS::SecretsManager::ResourcePolicy is service-assigned: an update that also
    sets Id in the template applies its policy change, yet Fn::GetAtt Id and the physical id stay
    the governed secret's ARN, never the templated value.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-xsvc-rpro-")
    stack_name = ctx.unique_name("sim2real-xsvc-rpro-")
    read = "secretsmanager:GetSecretValue"
    describe = "secretsmanager:DescribeSecret"

    ctx.on_cleanup(lambda: _erase_secret(sm, secret_name))
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_doc(secret_name, read, with_id=False),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, stack_id))
    status = _final_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    secret_arn = sm.describe_secret(SecretId=secret_name)["ARN"]
    assert _served_actions(sm, secret_arn) == [read], "the created policy is not served"
    assert _policy_id_output(cfn, stack_id) == secret_arn, "GetAtt Id before the update is not the ARN"

    cfn.update_stack(StackName=stack_id, TemplateBody=_doc(secret_name, describe, with_id=True))
    status = _final_status(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the update carrying a templated Id ended {status!r}"

    stop = time.monotonic() + 60
    while _served_actions(sm, secret_arn) != [describe] and time.monotonic() < stop:
        time.sleep(3)
    served = _served_actions(sm, secret_arn)
    assert served == [describe], f"after the update the secret serves {served!r}, expected [{describe!r}]"

    reported = _policy_id_output(cfn, stack_id)
    assert reported != _CHOSEN_ID, "Fn::GetAtt Id returned the template's chosen value"
    assert reported == secret_arn, "Fn::GetAtt Id after the update is not the governed secret's ARN"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="LockerPolicy")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == secret_arn, (
        "the policy's physical id changed away from the governed secret's ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
