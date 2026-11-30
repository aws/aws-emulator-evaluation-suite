"""deploy-lambda-version-templated-version-value-ignored-service-numbers-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-templated-version-value-ignored-service-numbers-one"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'served_by': context.function_version}\n"


def _function_template(fn_name: str) -> str:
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
        },
    })


def _version_template(fn_name: str, pinned: str | None) -> str:
    props = {"FunctionName": fn_name, "Description": "sim2real published build"}
    if pinned is not None:
        props["Version"] = pinned
    return json.dumps({
        "Resources": {"Published": {"Type": "AWS::Lambda::Version", "Properties": props}},
        "Outputs": {"Number": {"Value": {"Fn::GetAtt": ["Published", "Version"]}}},
    })


def _wait_settled(cf, stack_id: str, *, budget_s: float = 420.0) -> dict:
    """The stack's description once no operation on it is in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not desc["StackStatus"].endswith("_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stack stayed {desc['StackStatus']!r} for {budget_s}s")
        time.sleep(3)


def _delete_stack(cf, stack_id: str) -> None:
    """Delete by stack id; anything but DELETE_COMPLETE raises."""
    cf.delete_stack(StackName=stack_id)
    final = _wait_settled(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _stack_events(cf, stack_id: str) -> list[dict]:
    return [ev for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for ev in page["StackEvents"]]


def _deploy(ctx, cf, body: str, *, iam: bool = False) -> tuple[str, dict]:
    """Create a stack from ``body`` with its delete registered; return it settled."""
    caps = {"Capabilities": ["CAPABILITY_IAM"]} if iam else {}
    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-verro-"),
                               TemplateBody=body, Tags=_LABEL, **caps)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cf, sid))
    return stack_id, _wait_settled(cf, stack_id)


def _deploy_function(ctx, cf, fn_name: str, *, tries: int = 4) -> None:
    """Deploy role and function, starting over only while the new role is not yet assumable."""
    for attempt in range(tries):
        stack_id, desc = _deploy(ctx, cf, _function_template(fn_name), iam=True)
        if desc["StackStatus"] == "CREATE_COMPLETE":
            return
        role_lag = any(ev["LogicalResourceId"] == "Fn" and ev["ResourceStatus"] == "CREATE_FAILED"
                       and "assumed" in (ev.get("ResourceStatusReason") or "")
                       for ev in _stack_events(cf, stack_id))
        if attempt + 1 == tries or not role_lag:
            raise AssertionError(f"function stack ended {desc['StackStatus']!r}")
        _delete_stack(cf, stack_id)
        time.sleep(2 ** attempt * 5)


def _published(lam, fn_name: str) -> list[str]:
    pages = lam.get_paginator("list_versions_by_function").paginate(FunctionName=fn_name)
    return sorted(v["Version"] for page in pages for v in page["Versions"])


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AWS::Lambda::Version's Version is read-only: a templated value is not applied, the service
    numbers the first version 1, and Fn::GetAtt Version reports that number, which invokes.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-version.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-verro-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _deploy_function(ctx, cf, fn_name)
    assert _published(lam, fn_name) == ["$LATEST"], "a fresh function already has versions"

    _, stack = _deploy(ctx, cf, _version_template(fn_name, "7"))
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the template setting Version ended {stack['StackStatus']!r}, expected CREATE_COMPLETE")
    number = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["Number"]
    assert number == "1", f"GetAtt Version is {number!r}, expected the service-assigned '1'"
    assert _published(lam, fn_name) == ["$LATEST", "1"], (
        f"published versions are {_published(lam, fn_name)!r}, expected $LATEST and 1")

    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    got = _refusal(lambda: lam.get_function_configuration(FunctionName=fn_name, Qualifier="7"))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:7"), (
        f"the templated number 7 should not exist; GetFunctionConfiguration gave {got!r}")

    resp = lam.invoke(FunctionName=fn_name, Qualifier=number, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"invoking version {number!r} failed: {body!r}"
    assert body == {"served_by": "1"}, f"version 1 reported running as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
