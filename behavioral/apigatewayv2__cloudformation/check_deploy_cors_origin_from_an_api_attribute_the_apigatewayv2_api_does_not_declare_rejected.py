"""deploy-cors-origin-from-an-api-attribute-the-apigatewayv2-api-does-not-declare-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cors-origin-from-an-api-attribute-the-apigatewayv2-api-does-not-declare-rejected"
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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


def _template(site_name, backend_name, attribute):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "SiteApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": site_name, "ProtocolType": "HTTP", "Tags": {"sim2real": site_name},
            }},
            "BackendApi": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
                "Name": backend_name, "ProtocolType": "HTTP", "Tags": {"sim2real": backend_name},
                "CorsConfiguration": {
                    "AllowOrigins": [{"Fn::GetAtt": ["SiteApi", attribute]}],
                    "AllowMethods": ["GET"],
                },
            }},
        },
        "Outputs": {
            "SiteId": {"Value": {"Ref": "SiteApi"}},
            "BackendId": {"Value": {"Ref": "BackendApi"}},
        },
    })


def _budget(ctx, cap_s):
    """The smaller of ``cap_s`` and the time the runner leaves this check, less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _named(apis, name):
    return [a["ApiId"] for a in paginate(apis, "get_apis", "Items") if a["Name"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CORS origin from Fn::GetAtt ApiUrl, absent from AWS::ApiGatewayV2::Api, rolls the stack back.

    The dependent API is never made and the referenced one is removed; ApiEndpoint deploys.
    """
    cf = ctx.client("cloudformation")
    apis = ctx.client("apigatewayv2")
    good_site = ctx.unique_name("sim2real-cfnapiatt-gsite-")
    good_backend = ctx.unique_name("sim2real-cfnapiatt-gback-")
    bad_site = ctx.unique_name("sim2real-cfnapiatt-bsite-")
    bad_backend = ctx.unique_name("sim2real-cfnapiatt-bback-")

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnapiatt-good-"),
                           _template(good_site, good_backend, "ApiEndpoint"))
    status = wait_stack(cf, good_id, timeout_s=_budget(ctx, 300.0))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    site_endpoint = apis.get_api(ApiId=out["SiteId"])["ApiEndpoint"]
    cors = apis.get_api(ApiId=out["BackendId"]).get("CorsConfiguration", {})
    assert cors.get("AllowOrigins") == [site_endpoint], (
        f"control backend AllowOrigins {cors!r}, the site API's ApiEndpoint is {site_endpoint!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnapiatt-bad-"),
                          _template(bad_site, bad_backend, "ApiUrl"))
    status = wait_stack(cf, bad_id, timeout_s=_budget(ctx, 300.0))
    rows = decisive_rows(stack_events(cf, bad_id), "SiteApi", "BackendApi")
    assert status == "ROLLBACK_COMPLETE", f"stack reading SiteApi.ApiUrl ended {status!r}: {rows!r}"
    want = [("SiteApi", "CREATE_COMPLETE"), ("SiteApi", "DELETE_COMPLETE")]
    assert is_subsequence(want, rows), f"SiteApi rows {rows!r}, expected created then removed"
    backend_rows = [r for r in rows if r[0] == "BackendApi"]
    assert backend_rows == [("BackendApi", "CREATE_FAILED"), ("BackendApi", "DELETE_COMPLETE")], (
        f"BackendApi rows {backend_rows!r}, expected it to fail before it was ever created"
    )
    assert stack_outputs(cf, bad_id) == {}, "the rolled-back stack reports outputs"

    site_ids = [r["PhysicalResourceId"] for r in paginate(
        cf, "list_stack_resources", "StackResourceSummaries", StackName=bad_id)
        if r["LogicalResourceId"] == "SiteApi"]
    assert len(site_ids) == 1, f"expected one SiteApi physical id, got {len(site_ids)}"
    until_raises(lambda: apis.get_api(ApiId=site_ids[0]))
    gone = ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{site_ids[0]}")
    expect_error(lambda: apis.get_api(ApiId=site_ids[0]), *gone)
    for name in (bad_site, bad_backend):
        listed = _named(apis, name)
        assert listed == [], f"GetApis lists {len(listed)} API(s) the rolled-back stack named"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
