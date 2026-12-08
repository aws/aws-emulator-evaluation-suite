"""deploy-http-and-websocket-api-endpoint-outputs-equal-getapi-and-serve-as-a-cors-origin."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-http-and-websocket-api-endpoint-outputs-equal-getapi-and-serve-as-a-cors-origin"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

# ---- CloudFormation helpers ----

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


def _template(http_name, ws_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "HttpApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": http_name, "ProtocolType": "HTTP",
                "Tags": {"sim2real": http_name},
            }},
            "SocketApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": ws_name, "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.action",
                "Tags": {"sim2real": ws_name},
            }},
        },
        "Outputs": {
            "HttpId": {"Value": {"Ref": "HttpApi"}},
            "HttpEndpoint": {"Value": {"Fn::GetAtt": ["HttpApi", "ApiEndpoint"]}},
            "SocketId": {"Value": {"Ref": "SocketApi"}},
            "SocketEndpoint": {"Value": {"Fn::GetAtt": ["SocketApi", "ApiEndpoint"]}},
        },
    })


def _budget(ctx, cap_s):
    """The smaller of ``cap_s`` and the time the runner leaves this check, less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt ApiEndpoint of an HTTP and a WebSocket API is its bare origin, as GetApi has it.

    Each is the API id's host with no path, and the HTTP one is accepted as a CORS origin.
    """
    cf = ctx.client("cloudformation")
    apis = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-cfnapiep-")
    http_name = ctx.unique_name("sim2real-cfnapiep-http-")
    ws_name = ctx.unique_name("sim2real-cfnapiep-ws-")

    stack_id = create_stack(ctx, cf, stack, _template(http_name, ws_name))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 300.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)

    # Ref against an independent, paginated GetApis, matched by the declared names.
    listed = until(
        lambda: {a["Name"]: a["ApiId"] for a in paginate(apis, "get_apis", "Items")
                 if a["Name"] in (http_name, ws_name)},
        lambda got: len(got) == 2,
    )
    assert listed == {http_name: out["HttpId"], ws_name: out["SocketId"]}, (
        f"GetApis ids {listed!r}, stack Refs {out['HttpId']!r} / {out['SocketId']!r}"
    )

    for key, api_id, websocket, protocol in (
        ("HttpEndpoint", out["HttpId"], False, "HTTP"),
        ("SocketEndpoint", out["SocketId"], True, "WEBSOCKET"),
    ):
        endpoint = out[key]
        api = apis.get_api(ApiId=api_id)
        assert (api["ProtocolType"], api["ApiEndpoint"]) == (protocol, endpoint), (
            f"GetApi {api_id!r} answers {(api['ProtocolType'], api['ApiEndpoint'])!r}, "
            f"stack output {key} is {endpoint!r}"
        )
        bad = ctx.published_url_mismatch(
            endpoint, labels=(api_id, "execute-api", ctx.region), path="", websocket=websocket
        )
        assert not bad, f"{key} {endpoint!r}: {bad}"
        parts = urlsplit(endpoint)
        assert (parts.path, parts.query, parts.fragment) == ("", "", ""), (
            f"{key} {endpoint!r} carries a path, query or fragment: {parts!r}"
        )

    origin = out["HttpEndpoint"]
    updated = apis.update_api(ApiId=out["HttpId"], CorsConfiguration={"AllowOrigins": [origin]})
    assert updated["CorsConfiguration"]["AllowOrigins"] == [origin], (
        f"UpdateApi answered AllowOrigins {updated['CorsConfiguration']!r}, sent {[origin]!r}"
    )
    cors = apis.get_api(ApiId=out["HttpId"]).get("CorsConfiguration", {})
    assert cors.get("AllowOrigins") == [origin], (
        f"GetApi reads CorsConfiguration {cors!r} after setting AllowOrigins {[origin]!r}"
    )

    delete_stack(cf, stack_id)
    for api_id in (out["HttpId"], out["SocketId"]):
        until_raises(lambda a=api_id: apis.get_api(ApiId=a))
        gone = ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{api_id}")
        expect_error(lambda a=api_id: apis.get_api(ApiId=a), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
