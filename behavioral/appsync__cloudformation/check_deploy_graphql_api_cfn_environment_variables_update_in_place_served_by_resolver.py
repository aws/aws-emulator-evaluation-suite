"""deploy-graphql-api-cfn-environment-variables-update-in-place-served-by-resolver."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-api-cfn-environment-variables-update-in-place-served-by-resolver"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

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

    Grade the error afterwards; a success past the deadline fails.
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


# ---- Check-specific ----

_SDL = "type Query {\n  setting(key: String!): String\n}\n"

# The resolver answers whatever ctx.env holds for the asked key, or null when the key is unset.
_CODE = (
    "export function request(ctx) {\n"
    "  return { payload: null };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  const value = ctx.env[ctx.args.key];\n"
    "  return value === undefined ? null : value;\n"
    "}\n"
)

_FIRST = {"DeployTier": "canary", "FanOut": "4"}
_SECOND = {"DeployTier": "general"}

_ASK = "query Ask($k: String!) { setting(key: $k) }"


def _template(api_name, variables):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Graph": {"Type": "AWS::AppSync::GraphQLApi", "Properties": {
                "Name": api_name,
                "AuthenticationType": "API_KEY",
                "EnvironmentVariables": variables,
            }},
            "Key": {"Type": "AWS::AppSync::ApiKey", "Properties": {
                "ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]},
            }},
            "Schema": {"Type": "AWS::AppSync::GraphQLSchema", "Properties": {
                "ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]},
                "Definition": _SDL,
            }},
            "Blank": {"Type": "AWS::AppSync::DataSource", "Properties": {
                "ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]},
                "Name": "blank",
                "Type": "NONE",
            }},
            "Setting": {"Type": "AWS::AppSync::Resolver", "DependsOn": "Schema", "Properties": {
                "ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]},
                "TypeName": "Query",
                "FieldName": "setting",
                "DataSourceName": {"Fn::GetAtt": ["Blank", "Name"]},
                "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
                "Code": _CODE,
            }},
        },
        "Outputs": {
            "ApiId": {"Value": {"Fn::GetAtt": ["Graph", "ApiId"]}},
            "Url": {"Value": {"Fn::GetAtt": ["Graph", "GraphQLUrl"]}},
            "KeyValue": {"Value": {"Fn::GetAtt": ["Key", "ApiKey"]}},
        },
    })


def _tls(verify) -> ssl.SSLContext:
    """A TLS context honouring ``ctx.http_verify`` (True, False or a CA bundle path)."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    tls = ssl.create_default_context()
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _ask(ctx, url, api_key, key):
    """POST the setting query with the stack's API key; return (HTTP status, decoded body)."""
    req = urllib.request.Request(
        ctx.endpoint_url(url),
        data=json.dumps({"query": _ASK, "variables": {"k": key}}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _served(ctx, url, api_key, key, want):
    """Poll the endpoint until ``setting(key)`` answers ``want``; a new key or resolver settles."""
    expected = (200, {"data": {"setting": want}})
    return until(lambda: _ask(ctx, url, api_key, key), lambda got: got == expected, 120.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """EnvironmentVariables of an AWS::AppSync::GraphQLApi reach ctx.env of its resolvers, and a
    stack update replacing the map takes effect on the same API: a changed value is served and a
    dropped key reads as unset, both in GetGraphqlApiEnvironmentVariables and over GraphQL.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlapi.html
    https://docs.aws.amazon.com/appsync/latest/devguide/environment-variables.html
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-envcfn-")
    stack = ctx.unique_name("sim2real-xsvc-envcfn-stack-")

    stack_id = create_stack(ctx, cf, stack, _template(api_name, _FIRST))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    api_id, url, api_key = out["ApiId"], out["Url"], out["KeyValue"]

    # GetAtt ApiId against an independent, paginated listing by the declared name.
    owned = [a["apiId"] for a in paginate(appsync, "list_graphql_apis", "graphqlApis")
             if a["name"] == api_name]
    assert owned == [api_id], f"ListGraphqlApis holds {len(owned)} APIs named as declared"
    held = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert held["uris"]["GRAPHQL"] == url, "GetAtt GraphQLUrl differs from the API's GRAPHQL uri"
    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == _FIRST, f"environment variables after create: {stored!r}, want {_FIRST!r}"

    for key, value in sorted(_FIRST.items()):
        got = _served(ctx, url, api_key, key, value)
        assert got == (200, {"data": {"setting": value}}), f"setting({key!r}) answered {got!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(api_name, _SECOND))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert (after["ApiId"], after["Url"]) == (api_id, url), (
        "the update replaced the API: GetAtt ApiId or GraphQLUrl changed"
    )
    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == _SECOND, f"environment variables after update: {stored!r}, want {_SECOND!r}"

    got = _served(ctx, url, api_key, "DeployTier", _SECOND["DeployTier"])
    assert got == (200, {"data": {"setting": "general"}}), f"changed key answered {got!r}"
    got = _served(ctx, url, api_key, "FanOut", None)
    assert got == (200, {"data": {"setting": None}}), f"dropped key answered {got!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: appsync.get_graphql_api(apiId=api_id))
    try:
        appsync.get_graphql_api(apiId=api_id)
    except ClientError as exc:
        gone = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("GetGraphqlApi still answers after the stack delete")
    assert gone == ("NotFoundException", "API not found."), f"deleted API read as {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
