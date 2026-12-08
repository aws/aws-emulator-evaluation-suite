"""deploy-cfn-ec2-host-instance-family-and-instance-type-together-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-host-instance-family-and-instance-type-together-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_FAMILY = "c6i"

# EC2 keeps counting a just-released host toward the per-family host limit for some minutes
# (ReleaseHosts), so a rerun soon after a release is refused on the limit, not on the template.
_RELEASE_LAG = "it may take some time for them to stop counting towards your limit"


def _deploy_host_stack(ctx, cf, prefix, template_for, attempts=8):
    """Create a host stack, waiting out the documented released-host limit lag; return ids.

    Only a rollback whose Host reason is that lag is retried, after deleting the rolled-back
    stack; ``template_for(stack_name)`` builds each attempt's template.
    """
    pause = 30.0
    for attempt in range(1, attempts + 1):
        stack = ctx.unique_name(prefix)
        stack_id = create_stack(ctx, cf, stack, template_for(stack))
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status != "ROLLBACK_COMPLETE":
            return stack, stack_id, status
        reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Host" and e["ResourceStatus"] == "CREATE_FAILED"]
        if attempt == attempts or not any(_RELEASE_LAG in r for r in reasons):
            return stack, stack_id, status
        delete_stack(cf, stack_id)
        time.sleep(pause)  # poll-interval: backs off while released hosts stop counting
        pause = min(pause * 2, 120.0)
    raise AssertionError("unreachable")

# EC2's AllocateHosts refusal of the combination, as the resource handler reports it.
_REJECTED = (
    "Invalid request provided: You cannot specify InstanceFamily and InstanceType in the same request",
    "InvalidRequest",
)


def _usable_zone(ec2, instance_type):
    """The first available zone, by name, that offers ``instance_type``."""
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {instance_type!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _template(zone, marker, with_size):
    props = {
        "AvailabilityZone": zone,
        "InstanceFamily": _FAMILY,
        "Tags": [{"Key": "sim2real-dedicated", "Value": marker}],
    }
    if with_size:
        props["InstanceType"] = f"{_FAMILY}.large"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Host": {"Type": "AWS::EC2::Host", "Properties": props}},
        "Outputs": {"HostRef": {"Value": {"Ref": "Host"}}},
    })


def _hosts_tagged(ec2, marker):
    """Every host DescribeHosts lists under the template tag ``marker``, across all pages."""
    return paginate(ec2, "describe_hosts", "Hosts",
                    Filters=[{"Name": "tag:sim2real-dedicated", "Values": [marker]}])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Dedicated Host naming both InstanceFamily and InstanceType is refused.

    No host is allocated, while the same template with InstanceFamily alone allocates one.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    zone = _usable_zone(ec2, f"{_FAMILY}.large")
    bad = ctx.unique_name("sim2real-cfnhostfam-both-")

    # Positive control: the family alone allocates a host that takes every size of the family.
    good, good_id, status = _deploy_host_stack(
        ctx, cf, "sim2real-cfnhostfam-ok-", lambda name: _template(zone, name, with_size=False))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    host_id = stack_outputs(cf, good_id)["HostRef"]
    assert re.fullmatch(r"h-[0-9a-f]+", host_id), f"Ref of the host is not a host id: {host_id!r}"
    listed = until(lambda: _hosts_tagged(ec2, good), lambda hs: len(hs) == 1)
    got = [(h["HostId"], h["HostProperties"].get("InstanceFamily"),
            h["HostProperties"].get("InstanceType"), h["AllowsMultipleInstanceTypes"])
           for h in listed]
    assert got == [(host_id, _FAMILY, None, "on")], f"control host reads {got!r}"

    bad_id = create_stack(ctx, cf, bad, _template(zone, bad, with_size=True))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack naming both ended {status!r}: {decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by EC2: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Host"), ctx.account, bad)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Nothing was allocated for the refused template, and the control host is untouched.
    assert _hosts_tagged(ec2, bad) == [], "a host carries the refused template's tag"
    still = [(h["HostId"], h["State"]) for h in _hosts_tagged(ec2, good)]
    assert still == [(host_id, "available")], f"control host after the refusal {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
