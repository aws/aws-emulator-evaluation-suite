"""deploy-lambda-version-function-name-change-replaces-the-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-function-name-change-replaces-the-version"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "lambda"]


def _code(marker: str) -> str:
    return (
        "def main(event, context):\n"
        f"    return {{'from': '{marker}', 'version': context.function_version}}\n"
    )


def _template(fn_a: str, fn_b: str, target: str, tag: str) -> str:
    def fn(name: str, marker: str) -> dict:
        return {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": name, "Runtime": "python3.12", "Handler": "index.main",
                "Role": {"Fn::GetAtt": ["Exec", "Arn"]}, "Timeout": 10,
                "Code": {"ZipFile": _code(marker)},
                "Tags": [{"Key": "sim2real", "Value": tag}],
            },
        }

    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": tag}],
                },
            },
            "FnA": fn(fn_a, "alpha"),
            "FnB": fn(fn_b, "beta"),
            "Ver": {"Type": "AWS::Lambda::Version",
                    "Properties": {"FunctionName": {"Ref": target}}},
        },
        "Outputs": {"VersionArn": {"Value": {"Ref": "Ver"}}},
    }
    return json.dumps(body)


def _guard(step, absent_code: str):
    """Cleanup calling ``step``; only ``absent_code`` means it was already gone."""

    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent_code:
                raise

    return go


def _remove_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _clear_log_group(logs, group: str, *, streak: int = 2, wait_s: float = 3.0,
                     ceiling_s: float = 60.0) -> None:
    """Delete ``group`` until ``streak`` consecutive reads find it absent."""
    end = time.monotonic() + ceiling_s
    ok = 0
    while ok < streak:
        hits = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in hits):
            ok = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            ok += 1
        if ok < streak:
            if time.monotonic() > end:
                raise AssertionError(f"{group} kept coming back for {ceiling_s}s")
            time.sleep(wait_s)


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` fails with; success raises AssertionError."""
    try:
        val = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a not-found refusal, got a success: {val!r}")


def _invoke(lam, arn: str) -> dict:
    res = lam.invoke(FunctionName=arn, Payload=b"{}")
    data = json.loads(res["Payload"].read())
    assert "FunctionError" not in res, f"invoking the version errored: {data!r}"
    return data


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Pointing an AWS::Lambda::Version at another function is a replacement: the change set says
    the FunctionName change requires recreation, the new version runs the other function's code,
    and the replaced version is deleted from the first function.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    stack = ctx.unique_name("sim2real-xsvc-verfn-")
    fn_a = ctx.unique_name("sim2real-xsvc-verfn-a-")
    fn_b = ctx.unique_name("sim2real-xsvc-verfn-b-")
    for name in (fn_a, fn_b):
        ctx.on_cleanup(lambda g=f"/aws/lambda/{name}": _clear_log_group(logs, g))

    ctx.on_cleanup(_guard(lambda: _remove_stack(cfn, stack), "ValidationError"))
    cfn.create_stack(StackName=stack, TemplateBody=_template(fn_a, fn_b, "FnA", CHECK),
                     Capabilities=["CAPABILITY_IAM"],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    first = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Ver")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert first == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_a}:1", (
        f"the first version's physical id has the shape {first.split(':')[-2:]!r}")
    assert _invoke(lam, first) == {"from": "alpha", "version": "1"}, "first version misroutes"

    change_set = "sim2real-repoint"
    cfn.create_change_set(StackName=stack, ChangeSetName=change_set, ChangeSetType="UPDATE",
                          TemplateBody=_template(fn_a, fn_b, "FnB", CHECK),
                          Capabilities=["CAPABILITY_IAM"])
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack, ChangeSetName=change_set, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    desc = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in desc["Changes"]}
    assert set(changes) == {"Ver"}, f"the change set touches {sorted(changes)!r}, not only Ver"
    ver = changes["Ver"]
    assert (ver["Action"], ver["Replacement"]) == ("Modify", "True"), (
        f"Ver change is action {ver['Action']!r}, replacement {ver['Replacement']!r}")
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"]["RequiresRecreation"]) for d in ver["Details"]}
    assert ("Properties", "FunctionName", "Always") in targets, (
        f"the change set's targets for Ver are {sorted(targets)!r}")

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    cfn.get_waiter("stack_update_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    second = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Ver")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert second == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_b}:1", (
        f"the replacement's physical id has the shape {second.split(':')[-2:]!r}")
    assert _invoke(lam, second) == {"from": "beta", "version": "1"}, "the new version misroutes"

    gone = _refused(lambda: lam.get_function_configuration(FunctionName=fn_a, Qualifier="1"))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_a}:1",
    ), f"the replaced version still answers: {gone!r}"
    live_a = lam.get_function_configuration(FunctionName=fn_a)
    assert live_a["Version"] == "$LATEST", f"the first function itself reads {live_a['Version']!r}"

    _remove_stack(cfn, stack)
    after = _refused(lambda: lam.get_function_configuration(FunctionName=fn_b))
    assert after == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_b}",
    ), f"after the stack delete the second function answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
