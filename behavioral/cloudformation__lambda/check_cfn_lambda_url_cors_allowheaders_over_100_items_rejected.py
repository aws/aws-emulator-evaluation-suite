"""cfn-lambda-url-cors-allowheaders-over-100-items-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-cors-allowheaders-over-100-items-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED_STACK = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "REVIEW_IN_PROGRESS",
})
_HANDLER = "def handler(event, context):\n    return {'answer': 42}\n"


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cfn, stack_id: str, accept, budget_s: float = 420.0) -> str:
    """Poll the stack by id every 3 s until its status is in ``accept``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cfn, stack_id)
        if status in accept:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status not in _SETTLED_STACK:
        _await_stack(cfn, stack_id, _SETTLED_STACK)
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _propose(ctx, cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; the stack's delete is registered at once."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _remove_stack(cfn, sid))
    return resp["Id"]


def _settle_change_set(cfn, cs_arn: str, budget_s: float = 180.0) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_arn: str) -> list:
    """``(logical id, path, status, failure mode)`` of each VALIDATION_ERROR event, sorted."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_arn):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ValidationPath"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode")))
    return sorted(rows)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _template(function_name: str, headers: list) -> str:
    """A role, a zip function and an IAM-authenticated function URL allowing ``headers``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": [{"Key": "sim2real", "Value": function_name}]}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Code": {"ZipFile": _HANDLER},
                "Tags": [{"Key": "sim2real", "Value": function_name}]}},
            "Endpoint": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": {"Fn::GetAtt": ["Fn", "Arn"]}, "AuthType": "AWS_IAM",
                "Cors": {"AllowOrigins": ["https://www.example.com"], "AllowMethods": ["GET"],
                         "AllowHeaders": headers}}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Url whose Cors AllowHeaders lists 101 headers fails schema validation at that
    path and provisions nothing; the same URL allowing 100 headers deploys and Lambda's function
    URL configuration lists all 100.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    too_many_fn = ctx.unique_name("sim2real-xsvc-urlhdr-bad-")
    at_limit_fn = ctx.unique_name("sim2real-xsvc-urlhdr-ok-")
    at_limit = [f"x-probe-{i:03d}" for i in range(100)]
    too_many = at_limit + ["x-probe-100"]

    bad_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-urlhdr-bad-"),
                      _template(too_many_fn, too_many))
    good_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-urlhdr-ok-"),
                       _template(at_limit_fn, at_limit))

    bad = _settle_change_set(cfn, bad_cs)
    assert bad["Status"] == "FAILED", f"101-header change set ended {bad['Status']!r}"
    assert bad["ExecutionStatus"] == "UNAVAILABLE", (
        f"failed change set has ExecutionStatus {bad['ExecutionStatus']!r}, expected UNAVAILABLE"
    )
    errors = _validation_errors(cfn, bad_cs)
    want = [("Endpoint", "/Resources/Endpoint/Properties/Cors/AllowHeaders", "FAILED", "FAIL")]
    assert errors == want, f"VALIDATION_ERROR events: expected {want!r}, got {errors!r}"
    partition = bad["StackId"].split(":")[1]
    missing_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{too_many_fn}"
    absent = _refusal(lambda: lam.get_function(FunctionName=too_many_fn))
    assert absent == ("ResourceNotFoundException", f"Function not found: {missing_arn}"), (
        f"the refused template's function exists or answered {absent!r}"
    )

    good = _settle_change_set(cfn, good_cs)
    assert good["Status"] == "CREATE_COMPLETE", f"100-header change set ended {good['Status']!r}"
    assert _validation_errors(cfn, good_cs) == [], "the 100-header twin reported a validation error"
    cfn.execute_change_set(ChangeSetName=good_cs)
    status = _await_stack(cfn, good["StackId"], _SETTLED_STACK - {"REVIEW_IN_PROGRESS"})
    assert status == "CREATE_COMPLETE", f"the 100-header twin's stack ended {status!r}"

    url_conf = lam.get_function_url_config(FunctionName=at_limit_fn)
    assert url_conf["AuthType"] == "AWS_IAM", f"function URL AuthType is {url_conf['AuthType']!r}"
    allowed = url_conf["Cors"]["AllowHeaders"]
    assert sorted(h.lower() for h in allowed) == at_limit, (
        f"function URL allows {len(allowed)} headers, expected the 100 sent: {allowed[:3]!r}..."
    )
    assert url_conf["Cors"]["AllowOrigins"] == ["https://www.example.com"], (
        f"AllowOrigins read back as {url_conf['Cors']['AllowOrigins']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
