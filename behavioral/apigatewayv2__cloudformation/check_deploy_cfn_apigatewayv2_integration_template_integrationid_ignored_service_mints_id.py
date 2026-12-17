"""deploy-cfn-apigatewayv2-integration-template-integrationid-ignored-service-mints-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-integration-template-integrationid-ignored-service-mints-id"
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

# A value of the id's own shape that the template asks for; API Gateway never honours it.
_ASKED_ID = "zq9tmpl"
_NO_INTEGRATION = ("NotFoundException", "Invalid Integration identifier specified")


def _template(api_name):
    """A WebSocket API whose $default route targets a MOCK integration that names its own id."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Socket": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name, "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.op",
            }},
            "Echo": {"Type": "AWS::ApiGatewayV2::Integration", "Properties": {
                "ApiId": {"Ref": "Socket"}, "IntegrationType": "MOCK",
                "Description": "canned reply", "IntegrationId": _ASKED_ID,
            }},
            "Fallback": {"Type": "AWS::ApiGatewayV2::Route", "Properties": {
                "ApiId": {"Ref": "Socket"}, "RouteKey": "$default",
                "Target": {"Fn::Join": [
                    "/", ["integrations", {"Fn::GetAtt": ["Echo", "IntegrationId"]}]
                ]},
            }},
        },
        "Outputs": {
            "SocketId": {"Value": {"Ref": "Socket"}},
            "EchoRef": {"Value": {"Ref": "Echo"}},
            "EchoAttr": {"Value": {"Fn::GetAtt": ["Echo", "IntegrationId"]}},
        },
    })


def _api_gone(ctx, api_id):
    """The exact refusal GetApi gives for an API that no longer exists."""
    return ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{api_id}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """IntegrationId of an ApiGatewayV2 Integration is read-only: a template value is ignored, and
    the id API Gateway mints is what Ref, GetAtt, the physical id and the route target carry.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-xsvc-v2int-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack naming an IntegrationId ended {status!r}"
    out = stack_outputs(cf, stack_id)
    api_id, minted = out["SocketId"], out["EchoAttr"]

    assert minted != _ASKED_ID, f"GetAtt IntegrationId returned the template's own {_ASKED_ID!r}"
    assert out["EchoRef"] == minted, f"Ref {out['EchoRef']!r} differs from GetAtt {minted!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Echo"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == minted, f"physical id {physical!r} is not the minted id {minted!r}"

    # The independent list holds only the minted id; the asked-for one names nothing.
    listed = until(
        lambda: [(i["IntegrationId"], i["IntegrationType"], i.get("Description"))
                 for i in paginate(agw, "get_integrations", "Items", ApiId=api_id)],
        bool,
    )
    assert listed == [(minted, "MOCK", "canned reply")], f"GetIntegrations listed {listed!r}"
    expect_error(lambda: agw.get_integration(ApiId=api_id, IntegrationId=_ASKED_ID),
                 *_NO_INTEGRATION)

    # The consumer accepts the minted id: the route targets it.
    routes = [(r["RouteKey"], r.get("Target"))
              for r in paginate(agw, "get_routes", "Items", ApiId=api_id)]
    assert routes == [("$default", f"integrations/{minted}")], f"GetRoutes returned {routes!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: agw.get_api(ApiId=api_id))
    expect_error(lambda: agw.get_api(ApiId=api_id), *_api_gone(ctx, api_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
