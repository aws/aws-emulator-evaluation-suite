"""cfn-lambda-version-empty-description-validates-and-publishes-an-invocable-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-version-empty-description-validates-and-publishes-an-invocable-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_CAP_S = 300.0
_FN_DESCRIPTION = "function level description"
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'sum': event['x'] + event['y'], 'qualifier': context.invoked_function_arn"
    ".split(':')[-1]}\n"
)


def _template(function_name: str) -> str:
    """A role, a zip function and one AWS::Lambda::Version whose Description is empty."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                },
            },
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Description": _FN_DESCRIPTION,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Timeout": 15,
                    "MemorySize": 128,
                },
            },
            "Snapshot": {
                "Type": "AWS::Lambda::Version",
                "Properties": {"FunctionName": {"Ref": "Worker"}, "Description": ""},
            },
        },
        "Outputs": {"VersionNumber": {"Value": {"Fn::GetAtt": ["Snapshot", "Version"]}}},
    })


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An AWS::Lambda::Version with an empty Description passes property validation, publishes
    version 1 of the function, and that qualified version serves invokes until the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-cfnverdesc-")
    stack = ctx.unique_name("sim2real-cfnverdesc-stk-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, stack))
    cs = _propose(cfn, stack, _template(fn_name))
    status = _await_change_set(ctx, cfn, cs)
    assert status["Status"] == "CREATE_COMPLETE", (
        f"the change set ended {status['Status']!r} ({status.get('StatusReason')!r})"
    )
    rows = _validation_rows(cfn, cs)
    assert rows == [], f"an empty version Description raised validation errors: {rows!r}"
    cfn.execute_change_set(ChangeSetName=cs)
    final = _await_stack(ctx, cfn, stack)
    assert final == "CREATE_COMPLETE", (
        f"the stack ended {final!r}: {_failed_events(cfn, stack)!r}"
    )

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outputs.get("VersionNumber") == "1", f"stack outputs were {outputs!r}, expected version '1'"

    # the published version as Lambda lists it, beside the unpublished function
    versions = []
    for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=fn_name):
        versions.extend((v["Version"], v["Description"]) for v in page["Versions"])
    want = [("$LATEST", _FN_DESCRIPTION), ("1", "")]
    assert sorted(versions) == want, f"ListVersionsByFunction gave {sorted(versions)!r}, expected {want!r}"

    out = _invoke(lam, fn_name, {"x": 19, "y": 23}, qualifier="1")
    assert out == {"sum": 42, "qualifier": "1"}, (
        f"version 1 answered {out!r}, expected {{'sum': 42, 'qualifier': '1'}}"
    )

    # deleting the stack removes the version with its function
    _drop_stack(ctx, cfn, stack)
    got = _refusal(lambda: lam.get_function(FunctionName=fn_name, Qualifier="1"))
    want_err = ("ResourceNotFoundException",
                f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:1")
    assert got == want_err, f"GetFunction of version 1 after the delete answered {got!r}"


def _failed_events(cfn, stack: str) -> list:
    """(logical id, status, reason) of every *_FAILED stack event, for failure messages."""
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        out.extend((e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                   for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED"))
    return out


def _propose(cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; returns the change set id."""
    return cfn.create_change_set(
        StackName=stack, ChangeSetName="propose", ChangeSetType="CREATE", TemplateBody=body,
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]


def _deadline(ctx) -> float:
    left = ctx.time_left()
    cap = _WAIT_CAP_S if left is None else max(5.0, min(_WAIT_CAP_S, left - 10.0))
    return time.monotonic() + cap


def _await_change_set(ctx, cfn, cs_id: str) -> dict:
    """Poll DescribeChangeSet until change set creation reaches a terminal status."""
    end = _deadline(ctx)
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > end:
            raise AssertionError(f"change set still {cs['Status']!r} at the deadline")
        time.sleep(3)


def _await_stack(ctx, cfn, stack: str) -> str:
    """Poll DescribeStacks until the stack leaves every *_IN_PROGRESS status."""
    end = _deadline(ctx)
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not st.endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > end:
            raise AssertionError(f"stack {stack} still {st!r} at the deadline")
        time.sleep(4)


def _validation_rows(cfn, cs_id: str) -> list:
    """(logical id, ValidationName, status, failure mode, path) per VALIDATION_ERROR event."""
    rows = []
    token = None
    while True:
        kw = {"ChangeSetName": cs_id}
        if token:
            kw["NextToken"] = token
        page = cfn.describe_events(**kw)
        rows.extend(
            (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
             e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in page.get("OperationEvents", []) if e.get("EventType") == "VALIDATION_ERROR"
        )
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _invoke(lam, name: str, payload: dict, qualifier: str = "$LATEST") -> dict:
    resp = lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=json.dumps(payload).encode())
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler raised: {body!r}"
    return body


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_stack(ctx, cfn, stack: str) -> None:
    """Delete ``stack`` and wait for DELETE_COMPLETE; a stack that never existed is done."""
    try:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    if st == "DELETE_COMPLETE":
        return
    if st.endswith("_IN_PROGRESS") and st != "REVIEW_IN_PROGRESS":
        _await_stack(ctx, cfn, stack)
    cfn.delete_stack(StackName=stack)
    try:
        st = _await_stack(ctx, cfn, stack)
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    if st != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack} delete ended {st!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
