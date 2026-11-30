"""deploy-rotationschedule-template-id-ignored-getatt-returns-secret-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rotationschedule-template-id-ignored-getatt-returns-secret-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

# Answers every step at once: with rotation not started immediately, only testSecret is run.
_HANDLER = "def handler(event, context):\n    return None\n"


def _body(secret_name: str, schedule_id: str | None) -> str:
    """A secret with a rotation function and a schedule, optionally naming the schedule's Id."""
    schedule = {
        "SecretId": {"Ref": "Vault"},
        "RotationLambdaARN": {"Fn::GetAtt": ["Rotator", "Arn"]},
        "RotationRules": {"AutomaticallyAfterDays": 45},
        "RotateImmediatelyOnUpdate": False,
    }
    if schedule_id is not None:
        schedule["Id"] = schedule_id
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # The role grants nothing, so the function writes no log group.
            "RotatorRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                   "Principal": {"Service": "lambda.amazonaws.com"}}],
                }},
            },
            "Rotator": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.13", "Handler": "index.handler", "Timeout": 20,
                    "Role": {"Fn::GetAtt": ["RotatorRole", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                },
            },
            "RotatorInvoke": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Rotator"},
                    "Action": "lambda:InvokeFunction",
                    "Principal": "secretsmanager.amazonaws.com",
                    "SourceAccount": {"Ref": "AWS::AccountId"},
                },
            },
            "Vault": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": secret_name, "SecretString": "{\"k\":\"v\"}"},
            },
            "Schedule": {
                "Type": "AWS::SecretsManager::RotationSchedule",
                "DependsOn": "RotatorInvoke",
                "Properties": schedule,
            },
        },
        "Outputs": {"VaultArn": {"Value": {"Ref": "Vault"}}},
    })


def _status(cf, stack_id: str, want: set, budget_s: float) -> str:
    """Poll the stack until its status is in ``want``; raise when ``budget_s`` runs out."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in want:
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    _status(cf, stack_id, _DONE, 600)
    cf.delete_stack(StackName=stack_id)
    end = _status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600)
    assert end == "DELETE_COMPLETE", f"stack delete ended {end!r}"


def _launch(ctx, cf, name: str, body: str) -> str:
    """CreateStack tagged sim2real; the delete is registered as soon as AWS returns a StackId."""
    stack_id = cf.create_stack(
        StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove(cf, sid))
    return stack_id


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


_MISSING = ("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RotationSchedule's Id is read-only: an Id the template sets is ignored, and both
    Fn::GetAtt Id and Ref name the rotated secret's ARN, which Secrets Manager shows rotating.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-rotationschedule.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")

    stack = ctx.unique_name("sim2real-xsvc-rsid")
    secret = ctx.unique_name("sim2real-xsvc-rsid")
    forged = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{secret}-AbCdEf"
    template = _body(secret, forged)
    body = json.loads(template)
    body["Outputs"].update({
        "ScheduleId": {"Value": {"Fn::GetAtt": ["Schedule", "Id"]}},
        "ScheduleRef": {"Value": {"Ref": "Schedule"}},
        "RotatorArn": {"Value": {"Fn::GetAtt": ["Rotator", "Arn"]}},
    })
    stack_id = _launch(ctx, cf, stack, json.dumps(body))

    status = _status(cf, stack_id, _DONE, 600)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    vault = out["VaultArn"]
    prefix = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{secret}-"
    assert vault.startswith(prefix) and len(vault) == len(prefix) + 6, (
        f"Ref of the secret is not its ARN: {vault!r}")
    assert vault != forged, "the secret's ARN equals the Id the template set"
    assert out["ScheduleId"] == vault, (
        f"GetAtt Id {out['ScheduleId']!r} is not the secret ARN {vault!r}")
    assert out["ScheduleRef"] == vault, f"Ref {out['ScheduleRef']!r} is not {vault!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Schedule"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == vault, f"physical id {physical!r} is not the secret ARN {vault!r}"

    # The owning service, read by the Id the stack returned.
    seen = sm.describe_secret(SecretId=out["ScheduleId"])
    got = (seen["ARN"], seen["Name"], seen.get("RotationEnabled"), seen.get("RotationLambdaARN"),
           seen.get("RotationRules", {}).get("AutomaticallyAfterDays"))
    assert got == (vault, secret, True, out["RotatorArn"], 45), f"DescribeSecret gave {got!r}"
    assert _refusal(lambda: sm.describe_secret(SecretId=forged)) == _MISSING, (
        "the Id the template set names a secret")

    _remove(cf, stack_id)
    assert _refusal(lambda: sm.describe_secret(SecretId=vault)) == _MISSING, (
        "the secret outlived its stack")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
