"""deploy-rotationschedule-second-schedule-on-same-secret-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-rotationschedule-second-schedule-on-same-secret-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_FINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

# Never asked to rotate at once, the function only ever runs the testSecret step.
_CODE_ZIP = "def entry(event, context):\n    return 'ok'\n"


def _doc(names: dict, extra_on: str | None) -> str:
    """Secrets ``names`` (logical id -> name), a schedule on Main, and optionally a second
    schedule on the secret ``extra_on``."""
    res = {
        "ExecRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {"AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                               "Principal": {"Service": "lambda.amazonaws.com"}}],
            }},
        },
        "Worker": {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Runtime": "python3.13", "Handler": "index.entry", "Timeout": 10,
                "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}, "Code": {"ZipFile": _CODE_ZIP},
            },
        },
        "WorkerGrant": {
            "Type": "AWS::Lambda::Permission",
            "Properties": {
                "FunctionName": {"Ref": "Worker"}, "Action": "lambda:InvokeFunction",
                "Principal": "secretsmanager.amazonaws.com",
                "SourceAccount": {"Ref": "AWS::AccountId"},
            },
        },
        "Primary": {
            "Type": "AWS::SecretsManager::RotationSchedule",
            "DependsOn": "WorkerGrant",
            "Properties": {
                "SecretId": {"Ref": "Main"},
                "RotationLambdaARN": {"Fn::GetAtt": ["Worker", "Arn"]},
                "RotationRules": {"AutomaticallyAfterDays": 60},
                "RotateImmediatelyOnUpdate": False,
            },
        },
    }
    for logical, name in names.items():
        res[logical] = {"Type": "AWS::SecretsManager::Secret",
                        "Properties": {"Name": name, "SecretString": "seed"}}
    if extra_on is not None:
        res["Extra"] = {
            "Type": "AWS::SecretsManager::RotationSchedule",
            "DependsOn": ["WorkerGrant", "Primary"],
            "Properties": {
                "SecretId": {"Ref": extra_on},
                "RotationLambdaARN": {"Fn::GetAtt": ["Worker", "Arn"]},
                "RotationRules": {"AutomaticallyAfterDays": 15},
                "RotateImmediatelyOnUpdate": False,
            },
        }
    outputs = {f"{k}Arn": {"Value": {"Ref": k}} for k in names}
    outputs["WorkerArn"] = {"Value": {"Fn::GetAtt": ["Worker", "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outputs})


def _await(cf, stack_id: str, stop: set, limit_s: float = 600) -> str:
    """Status once DescribeStacks reports one in ``stop``; raise after ``limit_s``."""
    until = time.monotonic() + limit_s
    while True:
        now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if now in stop:
            return now
        if time.monotonic() > until:
            raise AssertionError(f"stack held {now!r} past {limit_s:.0f}s")
        time.sleep(2)


def _teardown_stack(cf, stack_id: str) -> None:
    """Delete once settled; wait for DELETE_COMPLETE and raise on any other end."""
    if _await(cf, stack_id, _FINAL) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _await(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert end == "DELETE_COMPLETE", f"delete reached {end!r}"


def _update(cf, stack_id: str, body: str) -> str:
    cf.update_stack(StackName=stack_id, TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
    return _await(cf, stack_id, _FINAL)


def _schedule(sm, arn: str) -> tuple:
    d = sm.describe_secret(SecretId=arn)
    return (bool(d.get("RotationEnabled")), d.get("RotationLambdaARN"),
            d.get("RotationRules", {}).get("AutomaticallyAfterDays"))


def _resources(cf, stack_id: str) -> dict:
    rows = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secret takes one RotationSchedule: a second one on it fails and the update rolls back
    without it, the secret still rotating, while a second one on another secret deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-rotationschedule.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-xsvc-rsdup")
    names = {"Main": ctx.unique_name("sim2real-xsvc-rsdup-m"),
             "Spare": ctx.unique_name("sim2real-xsvc-rsdup-s")}

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_doc(names, None), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _teardown_stack(cf, sid))
    created = _await(cf, stack_id, _FINAL)
    assert created == "CREATE_COMPLETE", f"create reached {created!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    main_arn, spare_arn, worker = out["MainArn"], out["SpareArn"], out["WorkerArn"]
    # Secrets Manager appends a dash and six random characters to the name in every ARN.
    owner = f"{ctx.region}:{ctx.account}"
    for key, arn in (("Main", main_arn), ("Spare", spare_arn)):
        want = rf"arn:aws:secretsmanager:{owner}:secret:{re.escape(names[key])}-[A-Za-z0-9]{{6}}"
        assert re.fullmatch(want, arn), f"{key} secret Ref {arn!r} is not its ARN"
    assert main_arn != spare_arn, "Main and Spare resolved to the same ARN"
    assert re.fullmatch(rf"arn:aws:lambda:{owner}:function:[\w-]{{1,64}}", worker), (
        f"rotation function Arn {worker!r} is not a Lambda function ARN")
    assert _schedule(sm, main_arn) == (True, worker, 60), f"main: {_schedule(sm, main_arn)!r}"

    # The one broken thing: the second schedule names the secret that already rotates.
    refused = _update(cf, stack_id, _doc(names, "Main"))
    events = cf.describe_stack_events(StackName=stack_id)["StackEvents"]
    failures = [(e["LogicalResourceId"], e.get("ResourceStatusReason", ""))
                for e in events if e["ResourceStatus"] == "CREATE_FAILED"]
    assert refused == "UPDATE_ROLLBACK_COMPLETE", f"update reached {refused!r}: {failures!r}"
    assert [f[0] for f in failures] == ["Extra"], f"failed resources {failures!r}"
    # Only enablement and the function are graded here: the rules after the refusal are not.
    assert _schedule(sm, main_arn)[:2] == (True, worker), (
        f"main after rollback: {_schedule(sm, main_arn)!r}")
    assert "Extra" not in _resources(cf, stack_id), "the refused schedule stayed in the stack"
    assert _schedule(sm, spare_arn)[0] is False, f"spare: {_schedule(sm, spare_arn)!r}"

    # The legal neighbour: the same second schedule on a secret with none deploys.
    accepted = _update(cf, stack_id, _doc(names, "Spare"))
    assert accepted == "UPDATE_COMPLETE", f"neighbour update reached {accepted!r}"
    assert _schedule(sm, spare_arn) == (True, worker, 15), f"spare: {_schedule(sm, spare_arn)!r}"
    assert _schedule(sm, main_arn)[:2] == (True, worker), f"main: {_schedule(sm, main_arn)!r}"
    assert _resources(cf, stack_id)["Extra"] == spare_arn, "Extra is not keyed by its secret"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
