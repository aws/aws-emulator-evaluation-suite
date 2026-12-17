"""deploy-ses-receipt-filter-filter-change-replaces-filter."""
from __future__ import annotations

import json
import time


from behavioral_harness import tags

CHECK = "deploy-ses-receipt-filter-filter-change-replaces-filter"
GROUP = "deploy"
SERVICES = ["cloudformation", "ses"]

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


# ---- Check-specific ----

def _filter_template(filter_name, cidr):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "IpAllow": {
                "Type": "AWS::SES::ReceiptFilter",
                "Properties": {
                    "Filter": {
                        "Name": filter_name,
                        "IpFilter": {"Policy": "Allow", "Cidr": cidr},
                    },
                },
            },
        },
        "Outputs": {"FilterRef": {"Value": {"Ref": "IpAllow"}}},
    })


def _own_filters(ses, *names):
    """ListReceiptFilters rows whose Name is one this check deployed, keyed by name."""
    return {f["Name"]: f["IpFilter"] for f in ses.list_receipt_filters()["Filters"]
            if f["Name"] in names}


def _planned_changes(ctx, cf, stack_id, template):
    """Create an UPDATE change set, wait for it to be planned and return (id, its Changes)."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-filter-cs-"),
        ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    planned = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                    lambda cs: cs["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set ended {planned['Status']!r}: {planned.get('StatusReason')!r}"
    )
    return change_set_id, planned["Changes"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a ReceiptFilter's Filter in a stack update replaces it: the change set plans a
    replacement, the stack's physical id moves to the new name, and SES lists only the new filter.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ses-receiptfilter.html
    """
    cf = ctx.client("cloudformation")
    ses = ctx.client("ses")
    stack = ctx.unique_name("sim2real-cfn-ipf-")
    first = ctx.unique_name("sim2real-ipf-a-")
    second = ctx.unique_name("sim2real-ipf-b-")
    for name in (first, second):
        # A filter the stack never reached is not found; the stack delete removes the rest.
        ctx.on_cleanup(lambda n=name: _drop_filter(ses, n))

    stack_id = create_stack(ctx, cf, stack, _filter_template(first, "192.0.2.128/25"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    assert stack_outputs(cf, stack_id) == {"FilterRef": first}, (
        f"Ref of the filter {stack_outputs(cf, stack_id)!r}, expected {first!r}"
    )
    listed = until(lambda: _own_filters(ses, first, second), lambda got: first in got)
    assert listed == {first: {"Policy": "Allow", "Cidr": "192.0.2.128/25"}}, (
        f"SES lists {listed!r} after the create"
    )
    before = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="IpAllow")
    assert before["StackResourceDetail"]["PhysicalResourceId"] == first, (
        f"physical id {before['StackResourceDetail']['PhysicalResourceId']!r}, expected {first!r}"
    )

    new_template = _filter_template(second, "198.51.100.0/24")
    change_set_id, changes = _planned_changes(ctx, cf, stack_id, new_template)
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"]["Replacement"], c["ResourceChange"]["Scope"]) for c in changes]
    assert plan == [("IpAllow", "Modify", "True", ["Properties"])], (
        f"planned changes {plan!r}, expected one replacing Modify of IpAllow"
    )
    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"replacing update ended {status!r}"

    after = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="IpAllow")
    assert after["StackResourceDetail"]["PhysicalResourceId"] == second, (
        f"physical id after the update {after['StackResourceDetail']['PhysicalResourceId']!r}, "
        f"expected {second!r}"
    )
    assert stack_outputs(cf, stack_id) == {"FilterRef": second}, (
        f"Ref after the update {stack_outputs(cf, stack_id)!r}, expected {second!r}"
    )
    listed = until(lambda: _own_filters(ses, first, second), lambda got: first not in got)
    assert listed == {second: {"Policy": "Allow", "Cidr": "198.51.100.0/24"}}, (
        f"SES lists {listed!r} after the replacement; the old filter must be gone"
    )

    delete_stack(cf, stack_id)
    gone = until(lambda: _own_filters(ses, first, second), lambda got: not got)
    assert gone == {}, f"SES still lists {gone!r} after the stack delete"


def _drop_filter(ses, name):
    """Delete the named filter when SES still lists it."""
    if _own_filters(ses, name):
        ses.delete_receipt_filter(FilterName=name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
