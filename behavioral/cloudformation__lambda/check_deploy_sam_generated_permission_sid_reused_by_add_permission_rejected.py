"""deploy-sam-generated-permission-sid-reused-by-add-permission-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sam-generated-permission-sid-reused-by-add-permission-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _sam_body() -> str:
    role = {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "lambda.amazonaws.com"}}]}}}
    function = {"Type": "AWS::Serverless::Function", "Properties": {
        "Runtime": "python3.12", "Handler": "index.handler", "InlineCode": _CODE,
        "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
        "Events": {"Ping": {"Type": "Api", "Properties": {"Path": "/ping", "Method": "get"}}}}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": "AWS::Serverless-2016-10-31",
        "Globals": {"Api": {"EndpointConfiguration": "REGIONAL",
                            "Auth": {"DefaultAuthorizer": "AWS_IAM"}}},
        "Resources": {"Exec": role, "Pinger": function},
    })


def _wait_for(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)``; past the budget, fail naming the last value."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _seconds(ctx, floor_s: float) -> float:
    remaining = ctx.time_left()
    return floor_s if remaining is None else max(floor_s, remaining - 90.0)


def _stack_status(cf, stack_id: str) -> str:
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _tear_down(cf, stack_id: str, budget_s: float) -> None:
    """Delete once nothing is in flight and require DELETE_COMPLETE."""
    def idle(s):
        return not s.endswith("_IN_PROGRESS") or s == "REVIEW_IN_PROGRESS"

    if _wait_for(lambda: _stack_status(cf, stack_id), idle, budget_s,
                 "stack before delete") == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _wait_for(lambda: _stack_status(cf, stack_id),
                    lambda s: not s.endswith("_IN_PROGRESS"), budget_s, "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _statements(lam, fn: str) -> list:
    return json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Lambda refuses AddPermission reusing the Sid of the permission a SAM Api event generated.

    A fresh Sid on the same function is accepted, and the refused call leaves the policy unchanged.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-samsid-")
    ids = {}
    ctx.on_cleanup(lambda: "stack" in ids and _tear_down(cf, ids["stack"], _seconds(ctx, 120.0)))

    made = cf.create_change_set(
        StackName=name, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=_sam_body(), Capabilities=["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ids["stack"] = made["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{name}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        ids["stack"]), "StackId is not a stack ARN of this Region and account"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        made["Id"]), "change set Id is not a change set ARN of this Region and account"
    cs = _wait_for(lambda: cf.describe_change_set(ChangeSetName=made["Id"]),
                   lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"),
                   _seconds(ctx, 120.0), "change set")
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}"
    cf.execute_change_set(ChangeSetName=made["Id"])
    final = _wait_for(lambda: _stack_status(cf, ids["stack"]),
                      lambda s: not s.endswith("_IN_PROGRESS"), _seconds(ctx, 300.0), "create")
    assert final == "CREATE_COMPLETE", f"stack ended {final!r}"

    by_id = {r["LogicalResourceId"]: r for page in
             cf.get_paginator("list_stack_resources").paginate(StackName=ids["stack"])
             for r in page["StackResourceSummaries"]}
    fn = by_id["Pinger"]["PhysicalResourceId"]
    sam_sid = by_id["PingerPingPermissionProd"]["PhysicalResourceId"]
    assert re.fullmatch(re.escape(f"{name}-Pinger") + r"[A-Za-z0-9]*-[A-Za-z0-9]{12}", fn), (
        f"function name {fn.replace(name, '<stack>')!r}"
    )
    assert re.fullmatch(re.escape(f"{name}-PingerPingPermissionProd-") + r"[A-Za-z0-9]{12}",
                        sam_sid), f"generated Sid {sam_sid.replace(name, '<stack>')!r}"
    before = _statements(lam, fn)
    assert [s["Sid"] for s in before] == [sam_sid], f"policy Sids {[s['Sid'] for s in before]!r}"
    source = before[0]["Condition"]["ArnLike"]["AWS:SourceArn"]

    def grant(sid):
        return lam.add_permission(FunctionName=fn, StatementId=sid,
                                  Action="lambda:InvokeFunction",
                                  Principal="apigateway.amazonaws.com", SourceArn=source)

    # Legal neighbour: the same grant under a Sid nothing holds yet.
    extra = "sim2real-extra-grant"
    grant(extra)
    ctx.on_cleanup(lambda: _drop_grant(lam, fn, extra))
    both = _wait_for(lambda: sorted(s["Sid"] for s in _statements(lam, fn)),
                     lambda v: len(v) == 2, _seconds(ctx, 30.0), "policy after grant")
    assert both == sorted([sam_sid, extra]), f"policy Sids {both!r}"
    lam.remove_permission(FunctionName=fn, StatementId=extra)

    try:
        accepted = grant(sam_sid)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a grant reusing the generated Sid was accepted: {accepted!r}")
    want = ("ResourceConflictException",
            f"The statement id ({sam_sid}) provided already exists. Please provide a new "
            "statement id, or remove the existing statement.")
    assert got == want, f"refusal {got!r}, expected {want!r}"

    after = _wait_for(lambda: _statements(lam, fn), lambda v: len(v) == 1,
                      _seconds(ctx, 30.0), "policy after refusal")
    assert after == before, f"policy after the refusal {after!r}, before {before!r}"

    _tear_down(cf, ids["stack"], _seconds(ctx, 120.0))


def _drop_grant(lam, fn: str, sid: str) -> None:
    """Remove the extra grant; a function or statement already gone is the end state."""
    try:
        lam.remove_permission(FunctionName=fn, StatementId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
