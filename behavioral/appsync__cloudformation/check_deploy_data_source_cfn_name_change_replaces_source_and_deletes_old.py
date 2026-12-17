"""deploy-data-source-cfn-name-change-replaces-source-and-deletes-old."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-data-source-cfn-name-change-replaces-source-and-deletes-old"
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


# ---- Check-specific ----

_SDL = "type Query { echo: String }\nschema { query: Query }\n"
_CODE = (
    "export function request(ctx) { return { payload: 'served' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_BEFORE, _AFTER = "first_source", "second_source"
_API_ID = re.compile(r"[a-z0-9]{26}")
_KEY_ID = re.compile(r"da2-[a-z0-9]{26}")


def _template(api_name, source_name):
    """One API_KEY GraphQL API whose Query.echo resolver reads a NONE data source by name."""
    api_id = {"Fn::GetAtt": ["Graph", "ApiId"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Graph": {"Type": "AWS::AppSync::GraphQLApi", "Properties": {
                "Name": api_name, "AuthenticationType": "API_KEY",
                "Tags": [{"Key": "sim2real-role", "Value": "rename"}],
            }},
            "Sdl": {"Type": "AWS::AppSync::GraphQLSchema",
                    "Properties": {"ApiId": api_id, "Definition": _SDL}},
            "Source": {"Type": "AWS::AppSync::DataSource", "Properties": {
                "ApiId": api_id, "Name": source_name, "Type": "NONE",
                "Description": "renamed source",
            }},
            "Echo": {"Type": "AWS::AppSync::Resolver", "DependsOn": "Sdl", "Properties": {
                "ApiId": api_id, "TypeName": "Query", "FieldName": "echo",
                "DataSourceName": {"Fn::GetAtt": ["Source", "Name"]},
                "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
                "Code": _CODE,
            }},
            "Key": {"Type": "AWS::AppSync::ApiKey", "Properties": {"ApiId": api_id}},
        },
        "Outputs": {
            "ApiId": {"Value": api_id},
            "Url": {"Value": {"Fn::GetAtt": ["Graph", "GraphQLUrl"]}},
            "SourceRef": {"Value": {"Ref": "Source"}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Source", "DataSourceArn"]}},
            "SourceName": {"Value": {"Fn::GetAtt": ["Source", "Name"]}},
        },
    })


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _echo(url, key, verify):
    """``(HTTP status, JSON body)`` of an API-key-authorized ``{ echo }`` query."""
    req = urllib.request.Request(
        url, data=json.dumps({"query": "{ echo }"}).encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _source_names(appsync, api_id):
    return sorted(s["name"] for s in paginate(appsync, "list_data_sources", "dataSources",
                                              apiId=api_id))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Changing Name on an AWS::AppSync::DataSource replaces it: the resolver moves to the new
    source and keeps serving, and the old source is deleted (GetDataSource is NotFoundException).

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-datasource.html
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-dsrename-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, _BEFORE))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    first = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    api_id = first["ApiId"]
    assert _API_ID.fullmatch(api_id), f"GetAtt ApiId {api_id!r} is not a 26-character API id"
    url = ctx.endpoint_url(first["Url"])
    first_arn = f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/datasources/{_BEFORE}"
    assert (first["SourceRef"], first["SourceArn"], first["SourceName"]) == (
        first_arn, first_arn, _BEFORE), f"Ref/GetAtt of the source {first!r}"
    names = until(lambda: _source_names(appsync, api_id), lambda n: _BEFORE in n)
    assert names == [_BEFORE], f"ListDataSources names {names!r}"
    keys = paginate(appsync, "list_api_keys", "apiKeys", apiId=api_id)
    assert len(keys) == 1, f"the API lists {len(keys)} keys, expected the stack's one"
    key = keys[0]["id"]
    assert _KEY_ID.fullmatch(key), f"ListApiKeys id {key!r} is not a da2- API key id"
    code, body = until(lambda: _echo(url, key, ctx.http_verify), lambda r: r[1].get("data"))
    assert (code, body) == (200, {"data": {"echo": "served"}}), f"echo answered {code} {body!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _AFTER))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"Name-changing update ended {status!r}"
    second = stack_outputs(cf, stack_id)
    second_arn = f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/datasources/{_AFTER}"
    assert (second["ApiId"], second["SourceRef"], second["SourceArn"], second["SourceName"]) == (
        api_id, second_arn, second_arn, _AFTER), f"outputs after the rename {second!r}"

    # Replacement under the default policy: the old source is deleted, not retained.
    names = until(lambda: _source_names(appsync, api_id), lambda n: n == [_AFTER])
    assert names == [_AFTER], f"ListDataSources names after the rename {names!r}"
    source = appsync.get_data_source(apiId=api_id, name=_AFTER)["dataSource"]
    got = {k: source.get(k) for k in ("name", "type", "description", "dataSourceArn")}
    want = {"name": _AFTER, "type": "NONE", "description": "renamed source",
            "dataSourceArn": second_arn}
    assert got == want, f"GetDataSource of the new source {got!r}, expected {want!r}"
    expect_error(lambda: appsync.get_data_source(apiId=api_id, name=_BEFORE),
                 "NotFoundException", f"Data source {_BEFORE} not found")
    resolver = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="echo")["resolver"]
    assert resolver.get("dataSourceName") == _AFTER, (
        f"resolver reads data source {resolver.get('dataSourceName')!r}, expected {_AFTER!r}"
    )
    rows = [(e["ResourceStatus"], e.get("PhysicalResourceId"))
            for e in stack_events(cf, stack_id)
            if e["LogicalResourceId"] == "Source" and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    assert rows == [("CREATE_COMPLETE", first_arn), ("UPDATE_COMPLETE", second_arn),
                    ("DELETE_COMPLETE", first_arn)], f"Source event rows {rows!r}"
    code, body = _echo(url, key, ctx.http_verify)
    assert (code, body) == (200, {"data": {"echo": "served"}}), (
        f"echo through the renamed source answered {code} {body!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: appsync.get_data_source(apiId=api_id, name=_AFTER),
                 "NotFoundException", "API not found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
