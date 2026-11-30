"""cfn-lambda-alias-getatt-aliasarn-is-the-service-arn-and-invokes-the-aliased-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-alias-getatt-aliasarn-is-the-service-arn-and-invokes-the-aliased-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_HANDLER = (
    "def handler(event, context):\n"
    "    return {'arn': context.invoked_function_arn, 'version': context.function_version}\n"
)


def _settle(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it is no longer in any *_IN_PROGRESS state."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete one stack by id and wait for DELETE_COMPLETE; any other outcome raises."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _settle(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _stack_body(function_name: str) -> str:
    """Role, zip function, its first version and an alias ``live`` pointing at that version."""
    alias = {"FunctionName": {"Ref": "Fn"}, "Name": "live",
             "FunctionVersion": {"Fn::GetAtt": ["Ver", "Version"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
                "Code": {"ZipFile": _HANDLER}}},
            "Ver": {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": "Fn"}}},
            "Al": {"Type": "AWS::Lambda::Alias", "Properties": alias},
        },
        "Outputs": {
            "AliasArnAtt": {"Value": {"Fn::GetAtt": ["Al", "AliasArn"]}},
            "AliasRef": {"Value": {"Ref": "Al"}},
        },
    })


def _launch(ctx, cf, logs, name: str, function_name: str, body: str) -> str:
    """CreateStack tagged sim2real; the function's log group reap runs after the stack delete."""
    ctx.on_cleanup(lambda g=f"/aws/lambda/{function_name}": _reap_log_group(logs, g))
    stack_id = cf.create_stack(StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _remove_stack(cf, s))
    return stack_id


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Fn::GetAtt AliasArn of an AWS::Lambda::Alias is the ARN Lambda itself reports for the alias,
    and invoking that ARN runs the version the alias names.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-cfal-")
    stack = ctx.unique_name("sim2real-cfal-stack-")

    stack_id = _launch(ctx, cf, logs, stack, fn, _stack_body(fn))
    partition = stack_id.split(":")[1]

    status = _settle(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"alias stack ended in {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    want = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}:live"
    got = (outputs.get("AliasArnAtt") == want, outputs.get("AliasRef") == want)
    assert got == (True, True), (
        f"(Fn::GetAtt AliasArn, Ref) equal to arn:<partition>:lambda:<region>:<account>:function:"
        f"<fn>:live: {got!r}, expected (True, True); output keys {sorted(outputs)!r}")

    live = lam.get_alias(FunctionName=fn, Name="live")
    assert (live["AliasArn"], live["FunctionVersion"]) == (want, "1"), (
        f"GetAlias (AliasArn matches GetAtt, FunctionVersion): "
        f"{(live['AliasArn'] == want, live['FunctionVersion'])!r}, expected (True, '1')")

    out = lam.invoke(FunctionName=outputs["AliasArnAtt"], Payload=b"{}")
    assert "FunctionError" not in out, f"invoking the alias ARN failed: {out.get('FunctionError')!r}"
    seen = json.loads(out["Payload"].read())
    assert (seen.get("arn") == want, seen.get("version")) == (True, "1"), (
        f"invoking Fn::GetAtt AliasArn ran (invoked ARN is the alias, version): "
        f"{(seen.get('arn') == want, seen.get('version'))!r}, expected (True, '1')")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
