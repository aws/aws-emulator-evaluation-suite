"""deploy-route53profiles-resource-association-reserved-firewall-priority-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-route53profiles-resource-association-reserved-firewall-priority-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, in seconds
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

_RESERVED = (
    '[RSLVR-02017] The priority value you provided is reserved. Provide a number between "100" '
    'and "9900". (Service: Route53Profiles, Status Code: 400, Request ID: <id>) '
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _host_template(profile_name, group_name, link_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "HostProfile": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
                "Name": profile_name,
            }},
            "FirstGroup": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
                "Name": group_name,
            }},
            "FirstLink": {"Type": "AWS::Route53Profiles::ProfileResourceAssociation",
                          "Properties": {
                              "Name": link_name,
                              "ProfileId": {"Ref": "HostProfile"},
                              "ResourceArn": {"Fn::GetAtt": ["FirstGroup", "Arn"]},
                              "ResourceProperties": json.dumps({"priority": 105}),
                          }},
        },
        "Outputs": {
            "ProfileRef": {"Value": {"Ref": "HostProfile"}},
            "LinkRef": {"Value": {"Ref": "FirstLink"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["FirstGroup", "Arn"]}},
        },
    })


def _guest_template(group_name, link_name, priority):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"HostProfileId": {"Type": "String"}},
        "Resources": {
            "ExtraGroup": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
                "Name": group_name,
            }},
            "ExtraLink": {"Type": "AWS::Route53Profiles::ProfileResourceAssociation",
                          "Properties": {
                              "Name": link_name,
                              "ProfileId": {"Ref": "HostProfileId"},
                              "ResourceArn": {"Fn::GetAtt": ["ExtraGroup", "Arn"]},
                              "ResourceProperties": json.dumps({"priority": priority}),
                          }},
        },
        "Outputs": {
            "LinkRef": {"Value": {"Ref": "ExtraLink"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["ExtraGroup", "Arn"]}},
        },
    })


def _links_of(r53p, profile_id):
    rows = paginate(r53p, "list_profile_resource_associations", "ProfileResourceAssociations",
                    ProfileId=profile_id)
    return sorted((a["Id"], a["ResourceArn"], json.loads(a.get("ResourceProperties") or "null"))
                  for a in rows)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation resource association with a reserved firewall priority fails and rolls back.

    The handler refuses priority 1 and the profile keeps only its valid association, while the
    same guest template with priority 150 attaches a second rule group to the same profile.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    host = ctx.unique_name("sim2real-cfnr53p-host-")
    profile_name = ctx.unique_name("sim2real-cfnr53p-hp-")
    bad_group = ctx.unique_name("sim2real-cfnr53p-bg-")
    bad_link = ctx.unique_name("sim2real-cfnr53p-bl-")
    good_group = ctx.unique_name("sim2real-cfnr53p-gg-")
    good_link = ctx.unique_name("sim2real-cfnr53p-gl-")

    host_id = create_stack(ctx, cf, host, _host_template(
        profile_name, ctx.unique_name("sim2real-cfnr53p-hg-"), ctx.unique_name("sim2real-cfnr53p-hl-")))
    status = wait_stack(cf, host_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"host stack ended {status!r}: {decisive_rows(stack_events(cf, host_id))!r}"
    )
    hosted = stack_outputs(cf, host_id)
    profile_id = hosted["ProfileRef"]
    params = [{"ParameterKey": "HostProfileId", "ParameterValue": profile_id}]
    first = (hosted["LinkRef"], hosted["GroupArn"], {"priority": 105})

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53p-bad-"),
                          _guest_template(bad_group, bad_link, 1), Parameters=params)
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"reserved-priority stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "ExtraLink"), ctx.account,
                         bad_link, bad_group)
    assert got == _RESERVED, f"handler reason {got!r}, expected {_RESERVED!r}"

    # Absence on the live profile: it still lists only the host's own association.
    kept = until(lambda: _links_of(r53p, profile_id), lambda r: len(r) == 1)
    assert kept == [first], f"after the rollback the profile lists {kept!r}"

    # Positive control: the same guest template with a priority in range attaches.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53p-good-"),
                           _guest_template(good_group, good_link, 150), Parameters=params)
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    guest = stack_outputs(cf, good_id)
    second = (guest["LinkRef"], guest["GroupArn"], {"priority": 150})
    both = until(lambda: _links_of(r53p, profile_id), lambda r: len(r) == 2)
    assert both == sorted([first, second]), f"with the control attached the profile lists {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
