"""deploy-resourcepolicy-getatt-id-is-the-secret-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcepolicy-getatt-id-is-the-secret-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_SETTLED = ("_COMPLETE", "_FAILED")


def _settle(cfn, stack_id: str, limit_s: float = 600.0) -> str:
    """Poll the stack until its status ends in _COMPLETE or _FAILED and return that status."""
    give_up = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status.endswith(_SETTLED):
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {limit_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _force_delete_secret(sm, name: str) -> None:
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"call was expected to fail but returned {answer!r}")


def _body(secret_name: str) -> str:
    owner = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}
    statement = {
        "Sid": "ReadByOwningAccount",
        "Effect": "Allow",
        "Principal": {"AWS": owner},
        "Action": "secretsmanager:GetSecretValue",
        "Resource": "*",
    }
    return json.dumps({
        "Resources": {
            "Vault": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": secret_name, "SecretString": "opaque-text-1"},
            },
            "VaultPolicy": {
                "Type": "AWS::SecretsManager::ResourcePolicy",
                "Properties": {
                    "SecretId": {"Ref": "Vault"},
                    "BlockPublicPolicy": True,
                    "ResourcePolicy": {"Version": "2012-10-17", "Statement": [statement]},
                },
            },
        },
        "Outputs": {
            "PolicyAttrId": {"Value": {"Fn::GetAtt": ["VaultPolicy", "Id"]}},
            "PolicyRef": {"Value": {"Ref": "VaultPolicy"}},
            "VaultArn": {"Value": {"Ref": "Vault"}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The service-assigned Id of an AWS::SecretsManager::ResourcePolicy, read through Fn::GetAtt,
    is the ARN of the secret it governs; that secret serves the templated statement and is gone
    once the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-xsvc-rpid-")
    stack_name = ctx.unique_name("sim2real-xsvc-rpid-")

    ctx.on_cleanup(lambda: _force_delete_secret(sm, secret_name))
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_body(secret_name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))

    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    }
    secret_arn = sm.describe_secret(SecretId=secret_name)["ARN"]
    assert outputs["VaultArn"] == secret_arn, "Ref of the secret is not the ARN DescribeSecret reports"
    assert outputs["PolicyAttrId"] == secret_arn, (
        "Fn::GetAtt VaultPolicy.Id is not the governed secret's ARN "
        f"(shape {outputs['PolicyAttrId'].split(':')[:6]!r})"
    )
    assert outputs["PolicyRef"] == outputs["PolicyAttrId"], "Ref and Fn::GetAtt Id of the policy differ"

    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="VaultPolicy")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == secret_arn, (
        "the policy's PhysicalResourceId is not the governed secret's ARN"
    )

    partition = secret_arn.split(":")[1]
    served = json.loads(sm.get_resource_policy(SecretId=secret_arn)["ResourcePolicy"])
    stmts = served["Statement"]
    assert len(stmts) == 1, f"secret serves {len(stmts)} statements, expected 1"
    got = stmts[0]
    assert (got["Sid"], got["Effect"], got["Action"], got["Resource"]) == (
        "ReadByOwningAccount", "Allow", "secretsmanager:GetSecretValue", "*"
    ), f"served statement differs from the template: {got!r}"
    assert got["Principal"] == {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}, (
        "served principal is not the owning account root"
    )

    _remove_stack(cfn, stack_id)
    code, message = _refusal(lambda: sm.describe_secret(SecretId=secret_arn))
    assert (code, message) == (
        "ResourceNotFoundException", "Secrets Manager can't find the specified secret."
    ), f"after stack delete DescribeSecret answered {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
