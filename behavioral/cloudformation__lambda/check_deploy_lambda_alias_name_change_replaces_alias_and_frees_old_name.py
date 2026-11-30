"""deploy-lambda-alias-name-change-replaces-alias-and-frees-old-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-alias-name-change-replaces-alias-and-frees-old-name"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'version': context.function_version,\n"
    "            'qualifier': context.invoked_function_arn.rsplit(':', 1)[-1]}\n"
)


def _stack_body(fn_name: str, alias: str) -> str:
    return json.dumps({
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
                    ],
                    "Tags": _LABEL,
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE}, "Tags": _LABEL,
                },
            },
            "Snapshot": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
            "Pointer": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {
                    "FunctionName": {"Ref": "Fn"}, "Name": alias,
                    "FunctionVersion": {"Fn::GetAtt": ["Snapshot", "Version"]},
                },
            },
        },
        "Outputs": {"AliasRef": {"Value": {"Ref": "Pointer"}}},
    })


def _idle(cf, stack_id: str, *, budget_s: float = 420.0) -> dict:
    """The stack once its current operation, if any, has finished."""
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"stack held {st['StackStatus']!r} past {budget_s}s")
        time.sleep(3)


def _destroy(cf, stack_id: str) -> None:
    """Delete by stack id; a final status other than DELETE_COMPLETE raises."""
    cf.delete_stack(StackName=stack_id)
    final = _idle(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _provision(ctx, cf, body: str, *, tries: int = 4) -> tuple[str, dict]:
    """Create the stack; a rollback due only to the fresh role's propagation starts over."""
    for attempt in range(tries):
        stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-alren-"),
                                   TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                                   Tags=_LABEL)["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _destroy(cf, sid))
        st = _idle(cf, stack_id)
        if st["StackStatus"] == "CREATE_COMPLETE":
            return stack_id, st
        role_lag = any(ev["LogicalResourceId"] == "Fn" and ev["ResourceStatus"] == "CREATE_FAILED"
                       and "assumed" in (ev.get("ResourceStatusReason") or "")
                       for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
                       for ev in page["StackEvents"])
        if attempt + 1 == tries or not role_lag:
            raise AssertionError(f"stack create ended {st['StackStatus']!r}")
        _destroy(cf, stack_id)
        time.sleep(2 ** attempt * 5)
    raise AssertionError("unreachable")


def _planned(cf, stack_id: str, name: str, *, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


def _run_through(lam, fn_name: str, qualifier: str) -> dict:
    resp = lam.invoke(FunctionName=fn_name, Qualifier=qualifier, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"invoke through {qualifier!r} failed: {body!r}"
    return body


def _reap_log_group(logs, name: str, *, quiet_reads: int = 3, budget_s: float = 150.0) -> None:
    """Delete ``name`` until it stays absent for ``quiet_reads`` reads; a late flush recreates it."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(5)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Name of AWS::Lambda::Alias is create-only: renaming it is planned and applied as a
    replacement, so the new name serves the version and the old name no longer resolves.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-alias.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-alren-fn-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id, first = _provision(ctx, cf, _stack_body(fn_name, "blue"))
    ref = {o["OutputKey"]: o["OutputValue"] for o in first["Outputs"]}["AliasRef"]
    assert ref == f"{fn_arn}:blue", f"Ref of the alias has the wrong shape: {ref.split(':')[5:]!r}"
    assert _run_through(lam, fn_name, "blue") == {"version": "1", "qualifier": "blue"}, (
        "the blue alias does not run version 1")

    plan = "sim2real-rename"
    cf.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                         TemplateBody=_stack_body(fn_name, "green"),
                         Capabilities=["CAPABILITY_IAM"], Tags=_LABEL)
    cs = _planned(cf, stack_id, plan)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    planned = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(planned) == ["Pointer"], f"resources the rename touches: {sorted(planned)!r}"
    change = planned["Pointer"]
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"renaming planned {change['Action']!r} with Replacement {change['Replacement']!r}")

    cf.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    after = _idle(cf, stack_id)
    assert after["StackStatus"] == "UPDATE_COMPLETE", f"rename ended {after['StackStatus']!r}"
    ref = {o["OutputKey"]: o["OutputValue"] for o in after["Outputs"]}["AliasRef"]
    assert ref == f"{fn_arn}:green", f"Ref after the rename has the wrong shape: {ref.split(':')[5:]!r}"

    green = lam.get_alias(FunctionName=fn_name, Name="green")
    assert green["FunctionVersion"] == "1", f"green points at {green['FunctionVersion']!r}"
    assert _run_through(lam, fn_name, "green") == {"version": "1", "qualifier": "green"}, (
        "the green alias does not run version 1")

    got = _refusal(lambda: lam.get_alias(FunctionName=fn_name, Name="blue"))
    assert got == ("ResourceNotFoundException", f"Cannot find alias arn: {fn_arn}:blue"), (
        f"the replaced alias should be gone; GetAlias gave {got!r}")
    names = sorted(a["Name"] for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn_name)
                   for a in page["Aliases"])
    assert names == ["green"], f"aliases on the function after the rename: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
