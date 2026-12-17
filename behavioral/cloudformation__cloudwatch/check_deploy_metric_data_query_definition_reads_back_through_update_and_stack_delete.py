"""deploy-metric-data-query-definition-reads-back-through-update-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-metric-data-query-definition-reads-back-through-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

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

_FIRST_SQL = 'SELECT MAX(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId)'
_SECOND_MATH = "SUM(METRICS())"


def _template(path, expression, query_type, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Saved": {"Type": "AWS::CloudWatch::MetricDataQueryDefinition",
                                "Properties": {
                                    "Path": path,
                                    "Expression": expression,
                                    "Type": query_type,
                                    "Tags": [{"Key": "sim2real-query", "Value": label}],
                                }}},
        "Outputs": {
            "SavedRef": {"Value": {"Ref": "Saved"}},
            "SavedId": {"Value": {"Fn::GetAtt": ["Saved", "Id"]}},
            "SavedArn": {"Value": {"Fn::GetAtt": ["Saved", "Arn"]}},
        },
    })


def _listed(cw):
    """Every saved query summary in the Region as {Id: (Path, Type)}, all pages."""
    items = paginate(cw, "list_metric_data_query_definitions", "Items")
    return {i["Id"]: (i["Path"], i["Type"]) for i in items}


def _tag_map(cw, arn):
    return {t["Key"]: t["Value"]
            for t in cw.list_tags_for_resource(ResourceARN=arn).get("Tags", [])}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's saved metric query reads back through CloudWatch, updates in place, then is gone.

    Ref, GetAtt, tags and every property match CloudWatch; the update keeps Id and CreatedAt; the
    stack delete leaves the Id not found and its path unlisted.
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-cfnmqd-rt-")
    first_path = f"{stack}/latency/max-cpu"
    second_path = f"{stack}/totals/sum-all"

    stack_id = create_stack(ctx, cf, stack, _template(first_path, _FIRST_SQL, "SQL", "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    def_id = out["SavedId"]
    arn = f"arn:{partition}:cloudwatch:{ctx.region}:{ctx.account}:metric-query-definition/{def_id}"

    # GetAtt Id against the independent paginated list, found by the path the template declared.
    listed = until(lambda: _listed(cw), lambda m: any(v[0] == first_path for v in m.values()))
    by_path = sorted(k for k, v in listed.items() if v[0] == first_path)
    assert by_path == [def_id], f"listed ids on the path {by_path!r}, GetAtt Id {def_id!r}"
    assert listed[def_id] == (first_path, "SQL"), f"summary {listed[def_id]!r}"

    got = until(lambda: cw.get_metric_data_query_definition(Id=def_id),
                lambda r: r["Path"] == first_path)
    assert (out["SavedRef"], out["SavedArn"], got["Arn"]) == (arn, arn, arn), (
        f"Ref {out['SavedRef']!r}, GetAtt Arn {out['SavedArn']!r}, service Arn {got['Arn']!r}, "
        f"expected {arn!r}"
    )
    fields = (got["Id"], got["Path"], got["Expression"], got["Type"])
    assert fields == (def_id, first_path, _FIRST_SQL, "SQL"), f"definition reads {fields!r}"
    created_at = got["CreatedAt"]
    tag_map = until(lambda: _tag_map(cw, arn), lambda m: "sim2real-query" in m)
    # The stack tag and CloudFormation's own aws:cloudformation:* tags propagate to the definition.
    system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
              "aws:cloudformation:logical-id": "Saved", "sim2real": stack}
    want_tags = {**system, "sim2real-query": "first"}
    assert tag_map == want_tags, f"tags {tag_map!r}, expected {want_tags!r}"

    # Every property is "No interruption": the update rewrites the same definition.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(second_path, _SECOND_MATH, "METRIC_MATH", "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after_out = stack_outputs(cf, stack_id)
    assert (after_out["SavedId"], after_out["SavedRef"]) == (def_id, arn), (
        f"after the update Id {after_out['SavedId']!r} Ref {after_out['SavedRef']!r}"
    )
    after = until(lambda: cw.get_metric_data_query_definition(Id=def_id),
                  lambda r: r["Path"] == second_path)
    fields = (after["Arn"], after["Path"], after["Expression"], after["Type"], after["CreatedAt"])
    assert fields == (arn, second_path, _SECOND_MATH, "METRIC_MATH", created_at), (
        f"updated definition reads {fields!r}"
    )
    assert after["UpdatedAt"] > got["UpdatedAt"], (
        f"UpdatedAt not advanced by the update: {got['UpdatedAt']!r} then {after['UpdatedAt']!r}"
    )
    listed = until(lambda: _listed(cw), lambda m: m.get(def_id) == (second_path, "METRIC_MATH"))
    on_old = sorted(k for k, v in listed.items() if v[0] == first_path)
    assert on_old == [], f"the replaced path is still listed under {on_old!r}"
    tag_map = until(lambda: _tag_map(cw, arn), lambda m: m.get("sim2real-query") == "second")
    want_tags = {**system, "sim2real-query": "second"}
    assert tag_map == want_tags, f"tags after update {tag_map!r}, expected {want_tags!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: cw.get_metric_data_query_definition(Id=def_id))
    gone = ("ResourceNotFoundException", f"No query found with id '{def_id}'.")
    expect_error(lambda: cw.get_metric_data_query_definition(Id=def_id), *gone)
    listed = until(lambda: _listed(cw), lambda m: def_id not in m)
    assert all(v[0] != second_path for v in listed.values()), "the deleted path is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
