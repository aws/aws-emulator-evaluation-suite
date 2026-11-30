"""deploy-lambda-alias-function-name-change-replaces-the-alias."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-alias-function-name-change-replaces-the-alias"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_CODE = (
    "def handler(event, context):\n"
    "    return {'name': context.function_name, 'version': context.function_version}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _function(role: str, name: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
        "Role": {"Fn::GetAtt": [role, "Arn"]}, "Code": {"ZipFile": _CODE},
        "MemorySize": 128, "Timeout": 10, "Tags": _MARK,
    }}


def _template(first: str, second: str, owner: str) -> str:
    """Two functions with one published version each; the alias sits on ``owner``."""
    return json.dumps({
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _TRUST, "Tags": _MARK,
                "Policies": [_inline_policy("AWSLambdaBasicExecutionRole")],
            }},
            "First": _function("Runner", first),
            "Second": _function("Runner", second),
            "FirstV1": {"Type": "AWS::Lambda::Version",
                        "Properties": {"FunctionName": {"Ref": "First"}}},
            "SecondV1": {"Type": "AWS::Lambda::Version",
                         "Properties": {"FunctionName": {"Ref": "Second"}}},
            "Live": {"Type": "AWS::Lambda::Alias", "Properties": {
                "Name": "live", "FunctionName": {"Ref": owner},
                "FunctionVersion": {"Fn::GetAtt": [f"{owner}V1", "Version"]},
            }},
        },
        "Outputs": {"LiveArn": {"Value": {"Fn::GetAtt": ["Live", "AliasArn"]}}},
    })


def _settled(cf, stack_id: str, budget_s: float = 480.0) -> dict:
    """The stack once no operation is in progress on it."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        assert time.monotonic() < deadline, f"stack still {stack['StackStatus']!r} after {budget_s}s"
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    final = _settled(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {final!r}")


def _role_not_ready(cf, stack_id: str) -> bool:
    """True when a function failed only because its new role could not be assumed yet."""
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for ev in page["StackEvents"]:
            if (ev["ResourceType"] == "AWS::Lambda::Function"
                    and ev["ResourceStatus"] == "CREATE_FAILED"
                    and "cannot be assumed" in (ev.get("ResourceStatusReason") or "")):
                return True
    return False


def _launch(ctx, cf, body: str, attempts: int = 3) -> tuple[str, dict]:
    for n in range(attempts):
        stack_id = cf.create_stack(
            StackName=ctx.unique_name("sim2real-xsvc-alfn-"), TemplateBody=body,
            Capabilities=["CAPABILITY_IAM"], Tags=_MARK)["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
        stack = _settled(cf, stack_id)
        if stack["StackStatus"] == "CREATE_COMPLETE":
            return stack_id, stack
        if n + 1 == attempts or not _role_not_ready(cf, stack_id):
            raise AssertionError(f"stack create ended {stack['StackStatus']!r}")
        _remove_stack(cf, stack_id)
        time.sleep(10 * (n + 1))
    raise AssertionError("no stack was created")


def _plan(cf, stack_id: str, name: str, body: str, budget_s: float = 180.0) -> dict:
    cf.create_change_set(StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
                         TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        assert time.monotonic() < deadline, f"change set still {cs['Status']!r} after {budget_s}s"
        time.sleep(2)


def _call(lam, fn: str, qualifier: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"{qualifier!r} invoke returned an error: {out!r}"
    return out


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; returning normally fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _clear_logs(logs, group: str, budget_s: float = 150.0) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept coming back for {budget_s}s")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """FunctionName of AWS::Lambda::Alias is create-only: pointing the alias at another function
    is a replacement, so the alias then runs the new function and no longer exists on the old one.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-alias.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    first = ctx.unique_name("sim2real-xsvc-alfn-a-")
    second = ctx.unique_name("sim2real-xsvc-alfn-b-")
    for fn in (first, second):
        ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _clear_logs(logs, g))
    arn_of = {fn: f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
              for fn in (first, second)}

    stack_id, stack = _launch(ctx, cf, _template(first, second, "First"))
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    assert out["LiveArn"] == f"{arn_of[first]}:live", (
        f"AliasArn names {out['LiveArn'].split(':')[6:]!r}, expected the first function's live")
    got = _call(lam, first, "live")
    assert got == {"name": first, "version": "1"}, f"first:live ran {got!r}"
    before = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Live")["StackResourceDetail"]["PhysicalResourceId"]

    moved = _template(first, second, "Second")
    cs = _plan(cf, stack_id, "sim2real-move-alias", moved)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(changes) == ["Live"], f"the move plans changes to {sorted(changes)!r}"
    live = changes["Live"]
    assert (live["Action"], live["Replacement"]) == ("Modify", "True"), (
        f"moving the alias plans {live['Action']!r} with Replacement {live['Replacement']!r}")
    by_name = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
               for d in live["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert by_name.get("FunctionName") == "Always", (
        f"RequiresRecreation per changed property: {by_name!r}")

    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-move-alias")
    stack = _settled(cf, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", f"update ended {stack['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    assert out["LiveArn"] == f"{arn_of[second]}:live", (
        f"AliasArn after the move names {out['LiveArn'].split(':')[6:]!r}")
    after = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Live")["StackResourceDetail"]["PhysicalResourceId"]
    assert after != before, "the alias kept its physical id across a replacement"

    alias = lam.get_alias(FunctionName=second, Name="live")
    assert (alias["AliasArn"], alias["FunctionVersion"]) == (f"{arn_of[second]}:live", "1"), (
        f"second:live reads version {alias['FunctionVersion']!r}")
    got = _call(lam, second, "live")
    assert got == {"name": second, "version": "1"}, f"second:live ran {got!r}"

    gone = _refused(lambda: lam.get_alias(FunctionName=first, Name="live"))
    code, text = gone
    assert code == "ResourceNotFoundException", (
        f"GetAlias on the old function gave code {gone[0]!r}")
    assert text.startswith("Cannot find alias arn: arn:") and text.endswith(
        f":function:{first}:live"), (
        "the not-found message does not name the removed resource")
    left = [a["Name"] for page in lam.get_paginator("list_aliases").paginate(FunctionName=first)
            for a in page["Aliases"]]
    assert left == [], f"the first function still lists aliases {left!r}"
    got = _call(lam, first, "1")
    assert got == {"name": first, "version": "1"}, f"the first function's version 1 ran {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
