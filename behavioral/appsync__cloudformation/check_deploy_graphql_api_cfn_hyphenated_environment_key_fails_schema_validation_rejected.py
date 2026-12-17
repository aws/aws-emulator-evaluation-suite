"""deploy-graphql-api-cfn-hyphenated-environment-key-fails-schema-validation-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-graphql-api-cfn-hyphenated-environment-key-fails-schema-validation-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


# ---- Check-specific ----

def _template(api_name, key):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Graph": {"Type": "AWS::AppSync::GraphQLApi", "Properties": {
                "Name": api_name,
                "AuthenticationType": "AWS_IAM",
                "EnvironmentVariables": {key: "on"},
            }},
        },
        "Outputs": {"ApiId": {"Value": {"Fn::GetAtt": ["Graph", "ApiId"]}}},
    })


def _apis_named(appsync, name):
    return [a["apiId"] for a in paginate(appsync, "list_graphql_apis", "graphqlApis")
            if a["name"] == name]


def _drop_apis_named(appsync, name):
    """Delete any API carrying ``name``; an API the refused create left behind is found by it."""
    for api_id in _apis_named(appsync, name):
        appsync.delete_graphql_api(apiId=api_id)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A hyphen in an EnvironmentVariables key of an AWS::AppSync::GraphQLApi breaks the type's key
    pattern: the stack fails on the property before any API exists, while the same template with
    the underscore key "Deploy_Tier" deploys and stores it.
    """
    cf = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    good_api = ctx.unique_name("sim2real-xsvc-envdash-ok-")
    bad_api = ctx.unique_name("sim2real-xsvc-envdash-bad-")

    # Positive control: the legal neighbour, the same key with an underscore.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-envdash-okstack-"),
                           _template(good_api, "Deploy_Tier"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    api_id = stack_outputs(cf, good_id)["ApiId"]
    assert _apis_named(appsync, good_api) == [api_id], "the control API is not listed by its name"
    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == {"Deploy_Tier": "on"}, f"control API stores {stored!r}"

    ctx.on_cleanup(lambda: _drop_apis_named(appsync, bad_api))
    bad_key = "Deploy-Tier"
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-envdash-badstack-"),
                          _template(bad_api, bad_key))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"hyphenated key stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want = [("Graph", "PROPERTY_VALIDATION", "FAILED", "FAIL", f"Unsupported property [{bad_key}]",
             "/Resources/Graph/Properties/EnvironmentVariables")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    # The refusal precedes the handler: the API resource never starts, so no API exists.
    started = decisive_rows(stack_events(cf, bad_id), "Graph")
    assert started == [], f"the API resource has rows {started!r} after a validation refusal"
    leftover = _apis_named(appsync, bad_api)
    assert leftover == [], f"{len(leftover)} API(s) exist under the refused template's name"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
