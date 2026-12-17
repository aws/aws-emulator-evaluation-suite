"""deploy-cfn-apigatewayv2-deployment-template-id-ref-refused-by-create-stage-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-deployment-template-id-ref-refused-by-create-stage-rejected"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

# ---- CloudFormation helpers. ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")



# ---- Check-specific: the template, then run(). ----

# A value of the id's own shape that the template asks for; API Gateway never mints it.
_ASKED_ID = "qx7tpl"
_NO_DEPLOYMENT = ("NotFoundException", "Invalid Deployment identifier specified")
_STAGE_REFUSED = ("BadRequestException", "Deployment id does not exist")


def _template(api_name):
    """A WebSocket API with a MOCK $default route and a Deployment that names its own id."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Socket": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name, "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.op",
            }},
            "Echo": {"Type": "AWS::ApiGatewayV2::Integration", "Properties": {
                "ApiId": {"Ref": "Socket"}, "IntegrationType": "MOCK",
            }},
            "Fallback": {"Type": "AWS::ApiGatewayV2::Route", "Properties": {
                "ApiId": {"Ref": "Socket"}, "RouteKey": "$default",
                "Target": {"Fn::Join": ["/", ["integrations", {"Ref": "Echo"}]]},
            }},
            "Snapshot": {"Type": "AWS::ApiGatewayV2::Deployment", "DependsOn": "Fallback",
                         "Properties": {"ApiId": {"Ref": "Socket"}, "Description": "pinned",
                                        "DeploymentId": _ASKED_ID}},
        },
        "Outputs": {
            "SocketId": {"Value": {"Ref": "Socket"}},
            "SnapshotRef": {"Value": {"Ref": "Snapshot"}},
        },
    })


def _stage_names(agw, api_id):
    return sorted(s["StageName"] for s in paginate(agw, "get_stages", "Items", ApiId=api_id))


def _drop_stage(agw, api_id, name):
    """Delete a stage this check made; an API the stack already removed has none to delete."""
    try:
        agw.delete_stage(ApiId=api_id, StageName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _api_gone(ctx, api_id):
    """The exact refusal GetApi gives for an API that no longer exists."""
    return ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{api_id}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template value for the read-only DeploymentId is what the stack's Ref returns, but API
    Gateway mints another id: CreateStage refuses the Ref and accepts the deployment the API lists.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-xsvc-v2dep-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack naming a DeploymentId ended {status!r}"
    out = stack_outputs(cf, stack_id)
    api_id = out["SocketId"]
    assert out["SnapshotRef"] == _ASKED_ID, (
        f"Ref of the Deployment is {out['SnapshotRef']!r}, expected the template's {_ASKED_ID!r}"
    )

    listed = until(
        lambda: [(d["DeploymentId"], d.get("Description"))
                 for d in paginate(agw, "get_deployments", "Items", ApiId=api_id)],
        bool,
    )
    assert len(listed) == 1, f"GetDeployments listed {len(listed)} deployments: {listed!r}"
    minted = listed[0][0]
    assert listed == [(minted, "pinned")], f"GetDeployments listed {listed!r}"
    assert minted != _ASKED_ID, "API Gateway minted the id the template asked for"
    expect_error(lambda: agw.get_deployment(ApiId=api_id, DeploymentId=_ASKED_ID),
                 *_NO_DEPLOYMENT)

    # Positive control: a stage on the deployment the API lists is created.
    ctx.on_cleanup(lambda: _drop_stage(agw, api_id, "listed"))
    agw.create_stage(ApiId=api_id, StageName="listed", DeploymentId=minted)
    got = agw.get_stage(ApiId=api_id, StageName="listed")
    assert got.get("DeploymentId") == minted, (
        f"stage 'listed' points at {got.get('DeploymentId')!r}, not the listed deployment"
    )

    # The one break: the stack's Ref as the stage's deployment.
    ctx.on_cleanup(lambda: _drop_stage(agw, api_id, "byref"))
    expect_error(
        lambda: agw.create_stage(ApiId=api_id, StageName="byref", DeploymentId=out["SnapshotRef"]),
        *_STAGE_REFUSED,
    )
    stages = until(lambda: _stage_names(agw, api_id), lambda names: names == ["listed"])
    assert stages == ["listed"], f"the refused CreateStage left stages {stages!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: agw.get_api(ApiId=api_id))
    expect_error(lambda: agw.get_api(ApiId=api_id), *_api_gone(ctx, api_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
