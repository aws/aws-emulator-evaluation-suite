"""deploy-lambda-eventinvokeconfig-function-name-change-replaces-the-config."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-eventinvokeconfig-function-name-change-replaces-the-config"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STAMP = [{"Key": "sim2real", "Value": CHECK}]


_INLINE_DOCUMENTS = {
    "AWSLambdaBasicExecutionRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "*"
            }
        ]
    }
}


def _inline_policy(name: str) -> dict:
    """The statements of the AWS-managed policy `name`, as a template role's inline policy."""
    return {"PolicyName": name, "PolicyDocument": _INLINE_DOCUMENTS[name]}


def _fn(name: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
        "Role": {"Fn::GetAtt": ["Role", "Arn"]},
        "Code": {"ZipFile": "def handler(event, context):\n    return event\n"},
        "Timeout": 5, "Tags": _STAMP,
    }}


def _stack(alpha: str, beta: str, target: str) -> str:
    """Two functions; the asynchronous-invocation settings belong to ``target``."""
    return json.dumps({
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [_inline_policy("AWSLambdaBasicExecutionRole")],
                "Tags": _STAMP,
            }},
            "Alpha": _fn(alpha),
            "Beta": _fn(beta),
            "AsyncSettings": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
                "FunctionName": {"Ref": target}, "Qualifier": "$LATEST",
                "MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 120,
            }},
        },
    })


def _quiet(cf, stack_id: str, budget_s: float = 480.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("IN_PROGRESS"):
            return st
        assert time.monotonic() < deadline, f"stack is {st['StackStatus']!r} after {budget_s}s"
        time.sleep(2)


def _teardown_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _quiet(cf, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _role_lag(cf, stack_id: str) -> bool:
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for e in page["StackEvents"]:
            if (e["ResourceStatus"] == "CREATE_FAILED"
                    and e["ResourceType"] == "AWS::Lambda::Function"
                    and "cannot be assumed" in (e.get("ResourceStatusReason") or "")):
                return True
    return False


def _create(ctx, cf, body: str, attempts: int = 3) -> str:
    for n in range(attempts):
        stack_id = cf.create_stack(
            StackName=ctx.unique_name("sim2real-xsvc-eicfn-"), TemplateBody=body,
            Capabilities=["CAPABILITY_IAM"], Tags=_STAMP)["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _teardown_stack(cf, sid))
        status = _quiet(cf, stack_id)["StackStatus"]
        if status == "CREATE_COMPLETE":
            return stack_id
        if n + 1 == attempts or not _role_lag(cf, stack_id):
            raise AssertionError(f"stack create ended {status!r}")
        _teardown_stack(cf, stack_id)
        time.sleep(10 * (n + 1))
    raise AssertionError("stack never reached CREATE_COMPLETE")


def _change_set(cf, stack_id: str, name: str, body: str, budget_s: float = 180.0) -> dict:
    cf.create_change_set(StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
                         TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        assert time.monotonic() < deadline, f"change set is {cs['Status']!r} after {budget_s}s"
        time.sleep(2)


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the error raised by ``fn``; a normal return fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail, it returned {got!r}")


def _configs(lam, fn: str) -> list:
    return [(c["FunctionArn"], c.get("MaximumRetryAttempts"), c.get("MaximumEventAgeInSeconds"))
            for page in lam.get_paginator("list_function_event_invoke_configs").paginate(
                FunctionName=fn)
            for c in page["FunctionEventInvokeConfigs"]]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """FunctionName of AWS::Lambda::EventInvokeConfig is create-only: retargeting it is a
    replacement, so the settings then apply to the new function and are removed from the old one.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    alpha = ctx.unique_name("sim2real-xsvc-eic-a-")
    beta = ctx.unique_name("sim2real-xsvc-eic-b-")
    base = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"

    stack_id = _create(ctx, cf, _stack(alpha, beta, "Alpha"))
    assert _configs(lam, alpha) == [(f"{base}{alpha}:$LATEST", 0, 120)], (
        f"alpha's configs after create: {len(_configs(lam, alpha))} entries")
    assert _configs(lam, beta) == [], "beta has a config before the retarget"

    cs = _change_set(cf, stack_id, "sim2real-retarget", _stack(alpha, beta, "Beta"))
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    planned = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(planned) == ["AsyncSettings"], f"retarget plans changes to {sorted(planned)!r}"
    rc = planned["AsyncSettings"]
    assert (rc["Action"], rc["Replacement"]) == ("Modify", "True"), (
        f"retarget planned {rc['Action']!r} with Replacement {rc['Replacement']!r}")
    recreate = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                for d in rc["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert recreate == {"FunctionName": "Always"}, f"RequiresRecreation per property {recreate!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-retarget")
    status = _quiet(cf, stack_id)["StackStatus"]
    assert status == "UPDATE_COMPLETE", f"retarget update ended {status!r}"

    got = lam.get_function_event_invoke_config(FunctionName=beta, Qualifier="$LATEST")
    assert (got["FunctionArn"], got["MaximumRetryAttempts"], got["MaximumEventAgeInSeconds"]) == (
        f"{base}{beta}:$LATEST", 0, 120), (
        f"beta reads retries {got.get('MaximumRetryAttempts')!r}, "
        f"age {got.get('MaximumEventAgeInSeconds')!r}")
    refused = _rejection(
        lambda: lam.get_function_event_invoke_config(FunctionName=alpha, Qualifier="$LATEST"))
    code, text = refused
    assert code == "ResourceNotFoundException", (
        f"alpha's config should be gone; the read gave code {refused[0]!r}")
    assert text.startswith("The function arn:") and text.endswith(
        f":function:{alpha}:$LATEST doesn't have an EventInvokeConfig"), (
        "the not-found message does not name the removed resource")
    assert _configs(lam, alpha) == [], "alpha still lists a config after the replacement"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
