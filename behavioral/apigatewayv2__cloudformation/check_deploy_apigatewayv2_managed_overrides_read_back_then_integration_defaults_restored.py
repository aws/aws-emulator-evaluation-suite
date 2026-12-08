"""deploy-apigatewayv2-managed-overrides-read-back-then-integration-defaults-restored."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-managed-overrides-read-back-then-integration-defaults-restored"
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_UPSTREAM = "https://example.com"
_HTTP_DEFAULT_TIMEOUT_MS = 30000


def _template(api_name, stage_note, integration_note):
    """A quick-create HTTP API and its managed overrides; no IntegrationOverrides when note is None."""
    overrides = {
        "ApiId": {"Ref": "QuickApi"},
        "Stage": {
            "Description": stage_note,
            "StageVariables": {"tier": "blue"},
            "DefaultRouteSettings": {
                "DetailedMetricsEnabled": False,
                "ThrottlingBurstLimit": 7,
                "ThrottlingRateLimit": 3.5,
            },
        },
        "Route": {"OperationName": "ForwardEverything"},
    }
    if integration_note is not None:
        overrides["Integration"] = {"Description": integration_note, "TimeoutInMillis": 12000}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "QuickApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": api_name,
                "ProtocolType": "HTTP",
                "Target": _UPSTREAM,
                "Tags": {"purpose": "managed-overrides"},
            }},
            "Overrides": {
                "Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides",
                "Properties": overrides,
            },
        },
        "Outputs": {
            "ApiRef": {"Value": {"Ref": "QuickApi"}},
            "OverridesRef": {"Value": {"Ref": "Overrides"}},
            "OverridesId": {"Value": {"Fn::GetAtt": ["Overrides", "Id"]}},
        },
    })


def _apis_named(agw, name):
    return [a["ApiId"] for a in paginate(agw, "get_apis", "Items") if a["Name"] == name]


def _only(items, what):
    assert len(items) == 1, f"expected one {what}, got {items!r}"
    return items[0]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ApiGatewayV2 managed overrides set the quick-create stage, route and integration as declared.

    Dropping IntegrationOverrides in an update restores the integration defaults, and deleting the
    stack removes the API.
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stack = ctx.unique_name("sim2real-xsvc-mgdov-")
    api_name = ctx.unique_name("sim2real-xsvc-mgdov-api-")
    stage_note = ctx.unique_name("sim2real-stage-")
    integration_note = ctx.unique_name("sim2real-integ-")

    stack_id = create_stack(ctx, cf, stack, _template(api_name, stage_note, integration_note))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Overrides"
    )["StackResourceDetail"]["PhysicalResourceId"]

    # Ref of the Api against an independent paginated list by its declared name.
    listed = until(lambda: _apis_named(agw, api_name), bool)
    assert listed == [out["ApiRef"]], f"GetApis by name {listed!r}, Ref {out['ApiRef']!r}"
    api_id = listed[0]
    ids = (physical, out["OverridesRef"], out["OverridesId"])
    assert ids == (api_id, api_id, api_id), (
        f"overrides physical id, Ref and GetAtt Id {ids!r}, expected the API id each time"
    )

    # The overrides' own read, keyed by its physical id.
    api = agw.get_api(ApiId=physical)
    got_api = {k: api.get(k) for k in ("ApiId", "Name", "ProtocolType", "ApiGatewayManaged")}
    want_api = {"ApiId": api_id, "Name": api_name, "ProtocolType": "HTTP",
                "ApiGatewayManaged": None}
    assert got_api == want_api, f"GetApi {got_api!r}, expected {want_api!r}"
    partition = stack_id.split(":")[1]
    api_arn = f"arn:{partition}:apigateway:{ctx.region}::/apis/{api_id}"
    api_tags = agw.get_tags(ResourceArn=api_arn).get("Tags", {})
    want_tags = {
        "purpose": "managed-overrides", "sim2real": stack,
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "QuickApi",
    }
    assert api_tags == want_tags, f"GetTags on the API ARN {api_tags!r}, expected {want_tags!r}"

    stage = agw.get_stage(ApiId=physical, StageName="$default")
    got_stage = {k: stage.get(k) for k in ("ApiGatewayManaged", "AutoDeploy", "Description",
                                           "StageVariables", "DefaultRouteSettings")}
    want_stage = {
        "ApiGatewayManaged": True, "AutoDeploy": True, "Description": stage_note,
        "StageVariables": {"tier": "blue"},
        "DefaultRouteSettings": {"DetailedMetricsEnabled": False, "ThrottlingBurstLimit": 7,
                                 "ThrottlingRateLimit": 3.5},
    }
    assert got_stage == want_stage, f"$default stage {got_stage!r}, expected {want_stage!r}"

    route_id = _only([r["RouteId"] for r in paginate(agw, "get_routes", "Items", ApiId=physical)],
                     "route")
    route = agw.get_route(ApiId=physical, RouteId=route_id)
    got_route = {k: route.get(k) for k in ("ApiGatewayManaged", "RouteKey", "OperationName")}
    want_route = {"ApiGatewayManaged": True, "RouteKey": "$default",
                  "OperationName": "ForwardEverything"}
    assert got_route == want_route, f"managed route {got_route!r}, expected {want_route!r}"
    integration_id = _only(
        [i["IntegrationId"] for i in paginate(agw, "get_integrations", "Items", ApiId=physical)],
        "integration",
    )
    assert route.get("Target") == f"integrations/{integration_id}", (
        f"route Target {route.get('Target')!r}"
    )

    def integration_view():
        got = agw.get_integration(ApiId=physical, IntegrationId=integration_id)
        return {k: got.get(k) for k in ("ApiGatewayManaged", "IntegrationType", "IntegrationUri",
                                        "Description", "TimeoutInMillis")}

    first = integration_view()
    want_first = {"ApiGatewayManaged": True, "IntegrationType": "HTTP_PROXY",
                  "IntegrationUri": _UPSTREAM, "Description": integration_note,
                  "TimeoutInMillis": 12000}
    assert first == want_first, f"managed integration {first!r}, expected {want_first!r}"

    # Removing IntegrationOverrides restores the integration's defaults; the stage keeps its own.
    second_note = ctx.unique_name("sim2real-stage-two-")
    cf.update_stack(StackName=stack_id, TemplateBody=_template(api_name, second_note, None))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want_after = {"ApiGatewayManaged": True, "IntegrationType": "HTTP_PROXY",
                  "IntegrationUri": _UPSTREAM, "Description": None,
                  "TimeoutInMillis": _HTTP_DEFAULT_TIMEOUT_MS}
    after = until(integration_view, lambda v: v == want_after)
    assert after == want_after, f"integration after the update {after!r}"
    stage_after = agw.get_stage(ApiId=physical, StageName="$default").get("Description")
    assert stage_after == second_note, f"stage Description after the update {stage_after!r}"
    assert _apis_named(agw, api_name) == [api_id], "the update replaced the API"

    delete_stack(cf, stack_id)
    until_raises(lambda: agw.get_api(ApiId=api_id))
    try:
        leftover = agw.get_api(ApiId=api_id)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message", ""), ctx.account, api_id))
    else:
        raise AssertionError(f"GetApi still answers after the stack delete: {leftover!r}")
    want = ("NotFoundException", "Invalid API identifier specified <account>:<name>")
    assert got == want, f"GetApi after the stack delete raised {got!r}, expected {want!r}"
    assert _apis_named(agw, api_name) == [], "GetApis still lists the deleted API"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
