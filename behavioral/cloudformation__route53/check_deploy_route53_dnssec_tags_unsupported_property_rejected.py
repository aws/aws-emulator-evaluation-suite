"""deploy-route53-dnssec-tags-unsupported-property-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-route53-dnssec-tags-unsupported-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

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


# ---- Check-specific: the template, then run(). ----

def _signing_template(zone_name, with_tags):
    signing = {"HostedZoneId": {"Ref": "Zone"}}
    if with_tags:
        signing["Tags"] = [{"Key": "sim2real-signing", "Value": zone_name}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": zone_name}},
            "Signing": {"Type": "AWS::Route53::DNSSEC", "Properties": signing},
        },
    })


def _zones_named(route53, zone_name):
    page = route53.list_hosted_zones_by_name(DNSName=zone_name, MaxItems="10")
    return [z["Id"] for z in page["HostedZones"] if z["Name"] == f"{zone_name}."]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Route53::DNSSEC takes no Tags: the property fails validation and nothing is created.

    The same template without Tags clears validation and creates its hosted zone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-dnssec.html
    """
    cf = ctx.client("cloudformation")
    route53 = ctx.client("route53")
    good_zone = f"{ctx.unique_name('sim2real-xsvc-sign-ok-')}.example.test"
    bad_zone = f"{ctx.unique_name('sim2real-xsvc-sign-tag-')}.example.test"

    # Control: no Tags, so validation passes and the stack provisions; signing a zone that holds no
    # key-signing key is refused by Route 53, and the rollback deletes the zone.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-r53sign-ok-"),
                           _signing_template(good_zone, with_tags=False))
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-r53sign-tag-"),
                          _signing_template(bad_zone, with_tags=True))

    status = wait_stack(cf, good_id)
    assert status == "ROLLBACK_COMPLETE", f"control stack ended {status!r}"
    rows = validation_rows(cf, good_id)
    assert rows == [], f"the template without Tags failed validation: {rows!r}"
    events = stack_events(cf, good_id)
    zone_rows = decisive_rows(events, "Zone")
    assert zone_rows[0] == ("Zone", "CREATE_COMPLETE"), (
        f"the control's hosted zone rows {zone_rows!r}"
    )

    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack with DNSSEC Tags ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want = [("Signing", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "Unsupported property [Tags]", "/Resources/Signing/Properties/Tags")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    provisioned = decisive_rows(stack_events(cf, bad_id), "Zone", "Signing")
    assert provisioned == [], f"the refused stack provisioned resources: {provisioned!r}"
    assert _zones_named(route53, bad_zone) == [], "a hosted zone for the refused stack exists"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
