"""deploy-graphql-api-cfn-template-api-id-ignored-minted-id-serves-query."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-api-cfn-template-api-id-ignored-minted-id-serves-query"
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
_ID = re.compile(r"[a-z2-7]{26}")  # AppSync mints API ids as 26 base32 characters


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

def _tls(verify):
    """The SSL context ``ctx.http_verify`` asks for: a CA bundle path, True or False."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    tls = ssl.create_default_context()
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _graphql(ctx, url, api_key, query, variables):
    """POST one GraphQL operation with the API key; ``(status, body)``, 0 while unreachable."""
    request = urllib.request.Request(
        ctx.endpoint_url(url),
        data=json.dumps({"query": query, "variables": variables}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")
    except urllib.error.URLError as exc:
        # A new API's host can take a moment to resolve; the caller polls past it.
        return 0, {"unreachable": str(exc.reason)}


# A well-formed 26-character API id that no API in any account was minted with by this check.
_TEMPLATE_API_ID = "zzzzzzzzzzzzzzzzzzzzzzzzzz"
_SDL = "type Query {\n  echo(word: String!): String\n}\n"
_RESOLVER_JS = (
    "export function request(ctx) { return { payload: ctx.args.word }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_QUERY = "query Ask($w: String!) { echo(word: $w) }"


def _template(api_name):
    api_ref = {"Fn::GetAtt": ["Api", "ApiId"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::AppSync::GraphQLApi", "Properties": {
                "Name": api_name, "AuthenticationType": "API_KEY", "ApiId": _TEMPLATE_API_ID,
            }},
            "Schema": {"Type": "AWS::AppSync::GraphQLSchema",
                       "Properties": {"ApiId": api_ref, "Definition": _SDL}},
            "Key": {"Type": "AWS::AppSync::ApiKey", "Properties": {"ApiId": api_ref}},
            "Local": {"Type": "AWS::AppSync::DataSource", "DependsOn": "Schema", "Properties": {
                "ApiId": api_ref, "Name": "localecho", "Type": "NONE"}},
            "Echo": {"Type": "AWS::AppSync::Resolver", "Properties": {
                "ApiId": api_ref, "TypeName": "Query", "FieldName": "echo",
                "DataSourceName": {"Fn::GetAtt": ["Local", "Name"]}, "Kind": "UNIT",
                "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
                "Code": _RESOLVER_JS}},
        },
        "Outputs": {
            "ApiId": {"Value": {"Fn::GetAtt": ["Api", "ApiId"]}},
            "ApiArn": {"Value": {"Fn::GetAtt": ["Api", "Arn"]}},
            "Url": {"Value": {"Fn::GetAtt": ["Api", "GraphQLUrl"]}},
            "KeyValue": {"Value": {"Fn::GetAtt": ["Key", "ApiKey"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """ApiId of AWS::AppSync::GraphQLApi is read-only: a templated ApiId is not used, GetAtt ApiId
    is the id AppSync mints, the templated id names no API, and the minted API serves a query.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlapi.html
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-tplapiid-")
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-tplapiid-stack-"),
                            _template(api_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    api_id = out["ApiId"]
    assert _ID.fullmatch(api_id), f"GetAtt ApiId is not 26 base32 characters: {api_id!r}"
    partition = stack_id.split(":")[1]
    assert api_id != _TEMPLATE_API_ID, "GetAtt ApiId is the id the template wrote"
    assert out["ApiArn"] == f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{api_id}", (
        "GetAtt Arn does not name the GetAtt ApiId"
    )

    # The independent list by name holds exactly the minted API.
    named = until(
        lambda: [a["apiId"] for a in paginate(appsync, "list_graphql_apis", "graphqlApis")
                 if a["name"] == api_name],
        bool,
    )
    assert named == [api_id], f"ListGraphqlApis found {len(named)} API(s) named for the stack"
    held = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert (held["name"], held["authenticationType"]) == (api_name, "API_KEY"), (
        f"GetGraphqlApi reads {held['authenticationType']!r} for the minted API"
    )
    assert held["uris"]["GRAPHQL"] == out["Url"], "GetAtt GraphQLUrl is not the API's GRAPHQL uri"
    refusal = ("NotFoundException", "API not found.")
    expect_error(lambda: appsync.get_graphql_api(apiId=_TEMPLATE_API_ID), *refusal)

    word = ctx.unique_name("w")
    status_body = until(
        lambda: _graphql(ctx, out["Url"], out["KeyValue"], _QUERY, {"w": word}),
        lambda r: r[0] == 200,
        timeout_s=120.0,
    )
    assert status_body[1] == {"data": {"echo": word}}, (
        f"the minted API answered {status_body[1]!r}; want the echoed word"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: appsync.get_graphql_api(apiId=api_id))
    refusal = ("NotFoundException", "API not found.")
    expect_error(lambda: appsync.get_graphql_api(apiId=api_id), *refusal)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
