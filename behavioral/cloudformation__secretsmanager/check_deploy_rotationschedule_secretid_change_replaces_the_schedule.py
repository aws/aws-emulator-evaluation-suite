"""deploy-rotationschedule-secretid-change-replaces-the-schedule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rotationschedule-secretid-change-replaces-the-schedule"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_GONE = ("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")

# testSecret is the only step a schedule that does not rotate at once ever runs; it succeeds.
_FN_SOURCE = "def main(event, context):\n    return {'step': event.get('Step')}\n"


def _template(first: str, second: str, rotated: str) -> str:
    """Two secrets, one rotation function, and a schedule on the secret named by ``rotated``."""
    def secret(name: str) -> dict:
        return {"Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": name, "GenerateSecretString": {"PasswordLength": 24}}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # No permissions: an invocation writes no log group.
            "FnRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                   "Principal": {"Service": "lambda.amazonaws.com"}}],
                }},
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.13", "Handler": "index.main", "Timeout": 15,
                    "MemorySize": 128, "Role": {"Fn::GetAtt": ["FnRole", "Arn"]},
                    "Code": {"ZipFile": _FN_SOURCE},
                },
            },
            "FnInvoke": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "Action": "lambda:InvokeFunction",
                    "Principal": "secretsmanager.amazonaws.com",
                    "SourceAccount": {"Ref": "AWS::AccountId"},
                },
            },
            "First": secret(first),
            "Second": secret(second),
            "Rotation": {
                "Type": "AWS::SecretsManager::RotationSchedule",
                "DependsOn": "FnInvoke",
                "Properties": {
                    "SecretId": {"Ref": rotated},
                    "RotationLambdaARN": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "RotationRules": {"ScheduleExpression": "cron(0 4 1 * ? *)", "Duration": "3h"},
                    "RotateImmediatelyOnUpdate": False,
                },
            },
        },
        "Outputs": {
            "FirstArn": {"Value": {"Ref": "First"}},
            "SecondArn": {"Value": {"Ref": "Second"}},
            "FnArn": {"Value": {"Fn::GetAtt": ["Fn", "Arn"]}},
            "RotationId": {"Value": {"Fn::GetAtt": ["Rotation", "Id"]}},
        },
    })


def _settle(cf, stack_id: str, accept: set, budget_s: float = 600) -> str:
    """Poll DescribeStacks until a status in ``accept``; raise past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in accept:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack stuck at {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cf, stack_id: str) -> None:
    """Delete the stack once it settles and wait for DELETE_COMPLETE, raising otherwise."""
    if _settle(cf, stack_id, _SETTLED) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert final == "DELETE_COMPLETE", f"stack delete finished {final!r}"


def _outputs(cf, stack_id: str) -> dict:
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def _change_set_ready(cf, stack_id: str, name: str) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE; a FAILED change set raises its status."""
    deadline = time.monotonic() + 300
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] == "CREATE_COMPLETE":
            return cs
        assert cs["Status"] != "FAILED", f"change set failed: {cs.get('StatusReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)


def _rotation_view(sm, arn: str) -> tuple:
    seen = sm.describe_secret(SecretId=arn)
    return (bool(seen.get("RotationEnabled")), seen.get("RotationLambdaARN"),
            seen.get("RotationRules", {}).get("ScheduleExpression"))


def _gone(sm, arn: str):
    try:
        found = sm.describe_secret(SecretId=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"secret still described after its stack was deleted: {found['Name']!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing a RotationSchedule at another secret is a replacement: the change set says so,
    the new secret gains the rotation, the old one loses it, and the schedule's Id moves.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-rotationschedule.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-xsvc-rsrep")
    first = ctx.unique_name("sim2real-xsvc-rsrep-a")
    second = ctx.unique_name("sim2real-xsvc-rsrep-b")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(first, second, "First"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cf, sid))
    status = _settle(cf, stack_id, _SETTLED)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}"
    out = _outputs(cf, stack_id)
    a_arn, b_arn, fn_arn = out["FirstArn"], out["SecondArn"], out["FnArn"]
    head = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
    for name, arn in ((first, a_arn), (second, b_arn)):
        pattern = head + re.escape(name) + "-[A-Za-z0-9]{6}"
        assert re.fullmatch(pattern, arn), f"secret {name} has Ref {arn!r}, not its ARN"
    assert a_arn != b_arn, "the two secrets report one ARN"
    fn_pattern = rf"arn:aws:lambda:{ctx.region}:{ctx.account}:function:[A-Za-z0-9_-]{{1,64}}"
    assert re.fullmatch(fn_pattern, fn_arn), f"function Arn {fn_arn!r} is not a Lambda ARN"
    assert out["RotationId"] == a_arn, f"schedule Id {out['RotationId']!r} is not {a_arn!r}"
    rotating = (True, fn_arn, "cron(0 4 1 * ? *)")
    assert _rotation_view(sm, a_arn) == rotating, f"first secret: {_rotation_view(sm, a_arn)!r}"
    assert _rotation_view(sm, b_arn)[0] is False, f"second secret: {_rotation_view(sm, b_arn)!r}"

    change = ctx.unique_name("sim2real-xsvc-rsrep-cs")
    cf.create_change_set(
        StackName=stack_id, ChangeSetName=change, ChangeSetType="UPDATE",
        TemplateBody=_template(first, second, "Second"), Capabilities=["CAPABILITY_IAM"],
    )
    cs = _change_set_ready(cf, stack_id, change)
    rows = [c["ResourceChange"] for c in cs["Changes"] if c["Type"] == "Resource"]
    plan = sorted((r["LogicalResourceId"], r["Action"], r.get("Replacement")) for r in rows)
    assert plan == [("Rotation", "Modify", "True")], f"change set plans {plan!r}"
    details = [(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation"))
               for d in rows[0]["Details"]]
    assert ("Properties", "SecretId", "Always") in details, f"change details {details!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName=change)
    status = _settle(cf, stack_id, _SETTLED)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"

    # The owning service: the rotation moved from the first secret to the second.
    assert _rotation_view(sm, b_arn) == rotating, f"second secret: {_rotation_view(sm, b_arn)!r}"
    assert _rotation_view(sm, a_arn)[0] is False, f"first secret: {_rotation_view(sm, a_arn)!r}"
    after = _outputs(cf, stack_id)
    assert after["RotationId"] == b_arn, f"schedule Id {after['RotationId']!r} is not {b_arn!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Rotation"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == b_arn, f"physical id {physical!r} did not move to {b_arn!r}"

    _drop_stack(cf, stack_id)
    assert _gone(sm, a_arn) == _GONE and _gone(sm, b_arn) == _GONE, "a secret outlived the stack"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
