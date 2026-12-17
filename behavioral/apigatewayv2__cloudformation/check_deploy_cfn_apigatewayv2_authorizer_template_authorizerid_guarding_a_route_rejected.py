"""deploy-cfn-apigatewayv2-authorizer-template-authorizerid-guarding-a-route-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-authorizer-template-authorizerid-guarding-a-route-rejected"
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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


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
_ASKED_ID = "kd4tmpl"


def _template(name, asked_id=None, guarded_route=False):
    """An HTTP API with a JWT authorizer issued by a user pool the template owns."""
    guard = {
        "ApiId": {"Ref": "Api"}, "AuthorizerType": "JWT", "Name": "orders-guard",
        "IdentitySource": ["$request.header.Authorization"],
        "JwtConfiguration": {"Audience": [{"Ref": "Client"}],
                             "Issuer": {"Fn::GetAtt": ["Pool", "ProviderURL"]}},
    }
    if asked_id is not None:
        guard["AuthorizerId"] = asked_id
    resources = {
        "Api": {"Type": "AWS::ApiGatewayV2::Api",
                "Properties": {"Name": name, "ProtocolType": "HTTP"}},
        "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {"UserPoolName": name}},
        "Client": {"Type": "AWS::Cognito::UserPoolClient",
                   "Properties": {"UserPoolId": {"Ref": "Pool"}, "ClientName": name}},
        "Guard": {"Type": "AWS::ApiGatewayV2::Authorizer", "Properties": guard},
    }
    outputs = {"ApiId": {"Value": {"Ref": "Api"}}}
    if guarded_route:
        resources["Orders"] = {"Type": "AWS::ApiGatewayV2::Route", "Properties": {
            "ApiId": {"Ref": "Api"}, "RouteKey": "GET /orders",
            "AuthorizationType": "JWT", "AuthorizerId": {"Ref": "Guard"},
        }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _api_ids(events):
    """Physical ids the Api resource reported as created, oldest first."""
    return [e["PhysicalResourceId"] for e in events
            if e["LogicalResourceId"] == "Api" and e["ResourceStatus"] == "CREATE_COMPLETE"]


def _api_gone(ctx, api_id):
    """The exact refusal GetApi gives for an API that no longer exists."""
    return ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{api_id}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A route guarded through Ref of an authorizer whose template sets the read-only AuthorizerId
    fails the stack, which rolls back and removes the API; without AuthorizerId the same template
    deploys and the route is guarded by the id API Gateway minted.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    good = ctx.unique_name("sim2real-xsvc-v2route-ok-")
    bad = ctx.unique_name("sim2real-xsvc-v2route-id-")

    good_id = create_stack(ctx, cf, good, _template(good, guarded_route=True))
    bad_id = create_stack(ctx, cf, bad, _template(bad, _ASKED_ID, guarded_route=True))

    # Positive control: no AuthorizerId; the route carries the one minted authorizer id.
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"the control stack ended {status!r}"
    api_id = stack_outputs(cf, good_id)["ApiId"]
    authorizers = until(
        lambda: [a["AuthorizerId"]
                 for a in paginate(agw, "get_authorizers", "Items", ApiId=api_id)],
        bool,
    )
    assert len(authorizers) == 1, f"the control API holds {len(authorizers)} authorizers"
    routes = until(
        lambda: [(r["RouteKey"], r.get("AuthorizationType"), r.get("AuthorizerId"))
                 for r in paginate(agw, "get_routes", "Items", ApiId=api_id)],
        bool,
    )
    assert routes == [("GET /orders", "JWT", authorizers[0])], (
        f"GetRoutes returned {routes!r}; expected GET /orders guarded by the minted authorizer"
    )

    # The one break: the authorizer names its own read-only AuthorizerId.
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"the stack naming an AuthorizerId ended {status!r}"
    assert stack_outputs(cf, bad_id) == {}, "a rolled-back stack published outputs"
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Guard", "Orders")
    assert rows == [("Guard", "CREATE_COMPLETE"), ("Orders", "CREATE_FAILED"),
                    ("Orders", "DELETE_COMPLETE"), ("Guard", "DELETE_COMPLETE")], (
        f"the Authorizer and route rows were {rows!r}: the authorizer should be created, the "
        "route guarded by its Ref should fail, then both should be rolled back"
    )
    created = _api_ids(events)
    assert len(created) == 1, f"the Api was created {len(created)} times"
    rolled_api = created[0]
    until_raises(lambda: agw.get_api(ApiId=rolled_api))
    expect_error(lambda: agw.get_api(ApiId=rolled_api), *_api_gone(ctx, rolled_api))

    delete_stack(cf, good_id)
    until_raises(lambda: agw.get_api(ApiId=api_id))
    expect_error(lambda: agw.get_api(ApiId=api_id), *_api_gone(ctx, api_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
