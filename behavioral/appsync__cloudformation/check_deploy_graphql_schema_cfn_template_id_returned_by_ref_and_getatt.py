"""deploy-graphql-schema-cfn-template-id-returned-by-ref-and-getatt."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-schema-cfn-template-id-returned-by-ref-and-getatt"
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

_SDL = "type Query {\n  %s: String\n}\n"


def _api(name):
    return {"Type": "AWS::AppSync::GraphQLApi",
            "Properties": {"Name": name, "AuthenticationType": "AWS_IAM"}}


def _template(names, schema_id, fields):
    """Two APIs, each with a schema; only the first schema carries a templated Id."""
    first = {"ApiId": {"Fn::GetAtt": ["Placed", "ApiId"]}, "Definition": _SDL % fields[0],
             "Id": schema_id}
    second = {"ApiId": {"Fn::GetAtt": ["Plain", "ApiId"]}, "Definition": _SDL % fields[1]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Placed": _api(names[0]),
            "Plain": _api(names[1]),
            "PlacedSchema": {"Type": "AWS::AppSync::GraphQLSchema", "Properties": first},
            "PlainSchema": {"Type": "AWS::AppSync::GraphQLSchema", "Properties": second},
        },
        "Outputs": {
            "PlacedApi": {"Value": {"Fn::GetAtt": ["Placed", "ApiId"]}},
            "PlainApi": {"Value": {"Fn::GetAtt": ["Plain", "ApiId"]}},
            "PlacedRef": {"Value": {"Ref": "PlacedSchema"}},
            "PlacedId": {"Value": {"Fn::GetAtt": ["PlacedSchema", "Id"]}},
            "PlainRef": {"Value": {"Ref": "PlainSchema"}},
            "PlainId": {"Value": {"Fn::GetAtt": ["PlainSchema", "Id"]}},
        },
    })


def _query_fields(appsync, api_id):
    """The field names of the Query type AppSync serves for ``api_id``."""
    doc = json.loads(appsync.get_introspection_schema(apiId=api_id, format="JSON")["schema"].read())
    types = {t["name"]: t for t in doc["data"]["__schema"]["types"]}
    return sorted(f["name"] for f in types["Query"]["fields"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Id written on AWS::AppSync::GraphQLSchema is what Ref and GetAtt Id return, while a schema
    without one returns its API id plus GraphQLSchema; both schemas are applied to their APIs.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlschema.html
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    names = (ctx.unique_name("sim2real-xsvc-schid-a-"), ctx.unique_name("sim2real-xsvc-schid-b-"))
    schema_id = ctx.unique_name("schema")
    fields = ("placedfield", "plainfield")
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-schid-stack-"),
                            _template(names, schema_id, fields))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    for key in ("PlacedApi", "PlainApi"):
        assert _ID.fullmatch(out[key]), f"{key} is not 26 base32 characters: {out[key]!r}"
    assert (out["PlacedRef"], out["PlacedId"]) == (schema_id, schema_id), (
        f"the templated schema's Ref and GetAtt Id are {out['PlacedRef']!r} and "
        f"{out['PlacedId']!r}; want the templated Id {schema_id!r}"
    )
    plain = f"{out['PlainApi']}GraphQLSchema"
    assert (out["PlainRef"], out["PlainId"]) == (plain, plain), (
        "the untemplated schema's Ref and GetAtt Id are not its API id plus GraphQLSchema"
    )

    # Each API is listed by its name and serves the schema its stack resource declared.
    for name, key, field in zip(names, ("PlacedApi", "PlainApi"), fields):
        listed = until(
            lambda n=name: [a["apiId"] for a in paginate(appsync, "list_graphql_apis",
                                                         "graphqlApis") if a["name"] == n],
            bool,
        )
        assert listed == [out[key]], f"ListGraphqlApis found {len(listed)} API(s) for {key}"
        state = appsync.get_schema_creation_status(apiId=out[key])["status"]
        assert state == "SUCCESS", f"{key} schema creation status is {state!r}"
        served = _query_fields(appsync, out[key])
        assert served == [field], f"{key} serves Query fields {served!r}; want [{field!r}]"

    delete_stack(cf, stack_id)
    for key in ("PlacedApi", "PlainApi"):
        until_raises(lambda k=key: appsync.get_graphql_api(apiId=out[k]))
        refusal = ("NotFoundException", "API not found.")
        expect_error(lambda k=key: appsync.get_graphql_api(apiId=out[k]), *refusal)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
