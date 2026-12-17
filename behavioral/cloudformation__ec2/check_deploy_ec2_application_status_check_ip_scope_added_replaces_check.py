"""deploy-ec2-application-status-check-ip-scope-added-replaces-check."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-application-status-check-ip-scope-added-replaces-check"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# CloudFormation helpers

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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----


def _template(marker, path, ip_scope=None):
    props = {
        "Protocol": "http", "Port": 9090, "Path": path,
        "Tags": [{"Key": "sim2real-asc", "Value": marker}],
    }
    if ip_scope is not None:
        props["IpScope"] = ip_scope
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Asc": {"Type": "AWS::EC2::ApplicationStatusCheck", "Properties": props}},
        "Outputs": {
            "AscArn": {"Value": {"Ref": "Asc"}},
            "AscId": {"Value": {"Fn::GetAtt": ["Asc", "ApplicationStatusCheckId"]}},
        },
    })


def _marked(ec2, marker):
    """Every listed check, across all pages, whose sim2real-asc tag is ``marker``, by id."""
    found, kw = {}, {}
    while True:
        page = ec2.describe_application_status_checks(**kw)
        for asc in page.get("ApplicationStatusChecks", []):
            tag_map = {t["Key"]: t["Value"] for t in asc.get("Tags", [])}
            if tag_map.get("sim2real-asc") == marker:
                found[asc["ApplicationStatusCheckId"]] = asc
        if not page.get("NextToken"):
            return found
        kw = {"NextToken": page["NextToken"]}


def _by_id(ec2, asc_id):
    return ec2.describe_application_status_checks(
        ApplicationStatusCheckIds=[asc_id])["ApplicationStatusChecks"]


def _drop_change_set(cf, change_set_id):
    """Delete an unexecuted change set; one already removed, or executed into the stack, is done."""
    try:
        # An executed change set cannot be deleted; it goes with the stack's own delete.
        if cf.describe_change_set(ChangeSetName=change_set_id)["ExecutionStatus"] == (
                "EXECUTE_COMPLETE"):
            return
        cf.delete_change_set(ChangeSetName=change_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ChangeSetNotFound":
            raise


def _planned(ctx, cf, stack_id, template, label):
    """Create an UPDATE change set, wait for CREATE_COMPLETE; return (id, the Asc change)."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=label, ChangeSetType="UPDATE",
        TemplateBody=template)["Id"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"changeSet/{re.escape(label)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        change_set_id), f"CreateChangeSet Id {change_set_id!r}"
    ctx.on_cleanup(lambda c=change_set_id: _drop_change_set(cf, c))
    described = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set {label} ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    changes = [c["ResourceChange"] for c in described["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == ["Asc"], f"planned changes {changes!r}"
    return change_set_id, changes[0]


def _targets(change):
    return sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                   d["Target"].get("RequiresRecreation")) for d in change["Details"])


def _shape(asc):
    return {k: asc.get(k) for k in ("Protocol", "Port", "Path", "IpScope")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding the create-only IpScope to a check that already reads private plans and performs a
    replacement with a new check id, while a Path edit plans an in-place change.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-ascips-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, "/live"))
    shaped = re.fullmatch(
        rf"arn:(aws[a-z-]*):cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        stack_id)
    assert shaped, f"CreateStack StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    asc_id = first["AscId"]
    assert re.fullmatch(r"asc-[0-9a-f]+", asc_id), f"GetAtt ApplicationStatusCheckId {asc_id!r}"
    partition = shaped[1]
    arn_base = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:application-status-check/"
    assert first["AscArn"] == arn_base + asc_id, f"Ref {first['AscArn']!r} for id {asc_id!r}"
    own = until(lambda: _marked(ec2, stack), bool)
    assert list(own) == [asc_id], f"checks tagged for this stack: {sorted(own)!r}"
    want = {"Protocol": "http", "Port": 9090, "Path": "/live", "IpScope": "private"}
    assert _shape(own[asc_id]) == want, f"the created check reads {_shape(own[asc_id])!r}"

    # Control: a mutable property is planned in place.
    path_set, path_change = _planned(ctx, cf, stack_id, _template(stack, "/alive"), "path-edit")
    got = (path_change["Action"], path_change["Replacement"], _targets(path_change))
    assert got == ("Modify", "False", [("Properties", "Path", "Never")]), (
        f"the Path edit is planned as {got!r}"
    )
    _drop_change_set(cf, path_set)

    scope_set, scope_change = _planned(ctx, cf, stack_id, _template(stack, "/live", "private"),
                                       "ip-scope")
    got = (scope_change["Action"], scope_change["Replacement"], _targets(scope_change))
    assert got == ("Modify", "True", [("Properties", "IpScope", "Always")]), (
        f"adding IpScope is planned as {got!r}"
    )
    cf.execute_change_set(ChangeSetName=scope_set)
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", (
        f"the IpScope update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = stack_outputs(cf, stack_id)
    new_id = second["AscId"]
    assert re.fullmatch(r"asc-[0-9a-f]+", new_id) and new_id != asc_id, (
        f"after adding IpScope the check id is {new_id!r}, the old one {asc_id!r}"
    )
    assert second["AscArn"] == arn_base + new_id, f"Ref {second['AscArn']!r} for id {new_id!r}"
    gone = until(lambda: _by_id(ec2, asc_id), lambda r: r == [])
    assert gone == [], f"the replaced check is still described: {gone!r}"
    now = until(lambda: _marked(ec2, stack), lambda m: list(m) == [new_id])
    assert _shape(now[new_id]) == want, f"the replacement reads {_shape(now[new_id])!r}"

    delete_stack(cf, stack_id)
    after = until(lambda: _by_id(ec2, new_id), lambda r: r == [])
    assert after == [], f"the stack's check is still described after the delete: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
