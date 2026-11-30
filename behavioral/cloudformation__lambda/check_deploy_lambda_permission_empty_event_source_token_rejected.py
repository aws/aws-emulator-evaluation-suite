"""deploy-lambda-permission-empty-event-source-token-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-empty-event-source-token-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_BODY = "def handler(event, context):\n    return len(event)\n"
_SHORTEST_TOKEN = "a"


def _token_grant(fn_name: str, token: str) -> dict:
    """A grant to S3 that only a caller presenting ``token`` satisfies; S3 never presents one."""
    return {"Type": "AWS::Lambda::Permission", "Properties": {
        "FunctionName": fn_name, "Action": "lambda:InvokeFunction",
        "Principal": "s3.amazonaws.com", "EventSourceToken": token}}


def _first_stack(fn_name: str) -> str:
    """The function, its role and a grant carrying a one-character token."""
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    one_char = _token_grant(fn_name, _SHORTEST_TOKEN)
    one_char["DependsOn"] = "Fn"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {"Type": "AWS::IAM::Role",
                       "Properties": {"AssumeRolePolicyDocument": assume}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["FnRole", "Arn"]}, "Code": {"ZipFile": _BODY}}},
            "OneCharToken": one_char,
        },
    })


def _read_status(cfn, stack_id: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise


def _wait_out(cfn, stack_id: str, limit_s: float = 600) -> str:
    """The first status that is not an *_IN_PROGRESS one; raise past ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        status = _read_status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack remained {status!r} for {limit_s}s")
        time.sleep(5)


def _delete(cfn, stack_id: str) -> None:
    if _wait_out(cfn, stack_id) in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack_id)
    status = _wait_out(cfn, stack_id)
    if status not in ("GONE", "DELETE_COMPLETE"):
        raise AssertionError(f"stack delete ended {status!r}")


def _property_failures(cfn, stack_id: str) -> list:
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack_id):
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
    return rows


def _conditions(lam, fn_name: str) -> list:
    return [s.get("Condition")
            for s in json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Permission with an empty EventSourceToken fails property validation and adds
    no grant; the one-character token deploys and is the function's only token condition."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-evtok-fn-")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    expected = [{"StringEquals": {"lambda:EventSourceToken": _SHORTEST_TOKEN}}]

    first = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-evtok-ok-"),
        TemplateBody=_first_stack(fn_name),
        Capabilities=["CAPABILITY_IAM"], Tags=marker,
    )["StackId"]
    ctx.on_cleanup(lambda sid=first: _delete(cfn, sid))
    status = _wait_out(cfn, first)
    assert status == "CREATE_COMPLETE", f"stack with the one-character token ended {status!r}"
    assert _conditions(lam, fn_name) == expected, (
        "the one-character token grant did not land as the function's single token condition")

    second = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-evtok-empty-"),
        TemplateBody=json.dumps({
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"EmptyToken": _token_grant(fn_name, "")}}),
        DisableRollback=True, Tags=marker,
    )["StackId"]
    ctx.on_cleanup(lambda sid=second: _delete(cfn, sid))
    status = _wait_out(cfn, second)
    assert status == "CREATE_FAILED", f"stack with the empty token ended {status!r}"

    failures = _property_failures(cfn, second)
    want = ("EmptyToken", "PROPERTY_VALIDATION", "FAILED",
            "/Resources/EmptyToken/Properties/EventSourceToken")
    # "" breaks both the schema's minLength 1 and its one-or-more-characters pattern.
    assert failures == [want, want], f"validation errors {failures!r}, expected {want!r} twice"
    leftovers = cfn.describe_stack_resources(StackName=second)["StackResources"]
    assert leftovers == [], f"refused stack holds {len(leftovers)} resource(s)"
    after = _conditions(lam, fn_name)
    assert after == expected, f"function grants changed to {len(after)} statement(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
