"""deploy-customer-profiles-event-trigger-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-customer-profiles-event-trigger-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "customer-profiles"]

# ---- CloudFormation helpers. ----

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


_OBJECT_TYPE = "sim2real_ticket"


def _template(domain, trigger, description, max_per_profile, with_trigger=True):
    resources = {
        "Domain": {"Type": "AWS::CustomerProfiles::Domain", "Properties": {
            "DomainName": domain, "DefaultExpirationDays": 7,
        }},
        "Tickets": {"Type": "AWS::CustomerProfiles::ObjectType", "Properties": {
            "DomainName": {"Ref": "Domain"},
            "ObjectTypeName": _OBJECT_TYPE,
            "Description": "support tickets matched to a profile by email",
            "Fields": [
                {"Name": "Email", "ObjectTypeField": {
                    "Source": "_source.Email", "Target": "_profile.EmailAddress",
                    "ContentType": "EMAIL_ADDRESS"}},
                {"Name": "Ticket", "ObjectTypeField": {
                    "Source": "_source.Ticket", "Target": "_profile.Attributes.Ticket",
                    "ContentType": "STRING"}},
            ],
            "Keys": [
                {"Name": "Email", "ObjectTypeKeyList": [
                    {"FieldNames": ["Email"], "StandardIdentifiers": ["PROFILE"]}]},
                {"Name": "Ticket", "ObjectTypeKeyList": [
                    {"FieldNames": ["Ticket"], "StandardIdentifiers": ["UNIQUE"]}]},
            ],
        }},
    }
    outputs = {"DomainRef": {"Value": {"Ref": "Domain"}}}
    if with_trigger:
        resources["Trigger"] = {
            "Type": "AWS::CustomerProfiles::EventTrigger", "DependsOn": "Tickets",
            "Properties": {
                "DomainName": {"Ref": "Domain"},
                "EventTriggerName": trigger,
                "ObjectTypeName": _OBJECT_TYPE,
                "Description": description,
                "EventTriggerConditions": [{
                    "LogicalOperator": "ANY",
                    "EventTriggerDimensions": [{"ObjectAttributes": [{
                        "FieldName": "Ticket", "ComparisonOperator": "BEGINS_WITH",
                        "Values": ["PRIORITY-"],
                    }]}],
                }],
                "EventTriggerLimits": {"EventExpiration": 7200, "Periods": [
                    {"Unit": "HOURS", "Value": 12, "MaxInvocationsPerProfile": max_per_profile},
                ]},
                "Tags": [{"Key": "sim2real-trigger", "Value": trigger}],
            },
        }
        outputs["TriggerRef"] = {"Value": {"Ref": "Trigger"}}
        outputs["TriggerCreatedAt"] = {"Value": {"Fn::GetAtt": ["Trigger", "CreatedAt"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _iso_millis(dt):
    """A service timestamp in the ISO-8601 UTC form CloudFormation's GetAtt carries."""
    utc = dt.astimezone(datetime.timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _failures(events):
    """Each failed resource with the reason CloudFormation recorded for it."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Customer Profiles event trigger reads back through Customer Profiles.

    Its conditions, limits, tags, Ref and GetAtt match; an update edits it in place, an update
    dropping it deletes only the trigger, and deleting the stack removes the domain.
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("customer-profiles")
    stack = ctx.unique_name("sim2real-xsvc-cfncp-trig-")
    domain = ctx.unique_name("sim2real-xsvc-cfncp-trigdom-")
    trigger = ctx.unique_name("sim2real-xsvc-cfncp-trig-et-")

    stack_id = create_stack(ctx, cf, stack, _template(domain, trigger, "priority tickets", 3))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["DomainRef"] == domain, f"domain Ref {out['DomainRef']!r} != {domain!r}"

    # The Ref is the primary identifier joined with "|"; the trigger is found by an independent list.
    assert out["TriggerRef"] == f"{domain}|{trigger}", f"trigger Ref {out['TriggerRef']!r}"
    listed = until(
        lambda: [t["EventTriggerName"] for t in paginate(
            cp, "list_event_triggers", "Items", DomainName=domain)],
        lambda names: trigger in names,
    )
    assert listed == [trigger], f"ListEventTriggers names {listed!r}, expected only {trigger!r}"

    got = cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger)
    want_conditions = [{
        "EventTriggerDimensions": [{"ObjectAttributes": [{
            "FieldName": "Ticket", "ComparisonOperator": "BEGINS_WITH", "Values": ["PRIORITY-"],
        }]}],
        "LogicalOperator": "ANY",
    }]
    want_limits = {"EventExpiration": 7200, "Periods": [
        {"Unit": "HOURS", "Value": 12, "MaxInvocationsPerProfile": 3, "Unlimited": False},
    ]}
    seen = {k: got.get(k) for k in ("EventTriggerName", "ObjectTypeName", "Description",
                                     "EventTriggerConditions", "EventTriggerLimits")}
    want = {"EventTriggerName": trigger, "ObjectTypeName": _OBJECT_TYPE,
            "Description": "priority tickets", "EventTriggerConditions": want_conditions,
            "EventTriggerLimits": want_limits}
    assert seen == want, f"GetEventTrigger read {seen!r}, expected {want!r}"
    assert out["TriggerCreatedAt"] == _iso_millis(got["CreatedAt"]), (
        f"GetAtt CreatedAt {out['TriggerCreatedAt']!r}, service CreatedAt {got['CreatedAt']!r}"
    )
    want_tags = {
        "sim2real-trigger": trigger, "sim2real": stack,
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Trigger",
    }
    assert got.get("Tags") == want_tags, f"trigger tags {got.get('Tags')!r}"

    # An in-place update: the description and the per-profile cap change on the same trigger.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(domain, trigger, "escalated", 5))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    after = until(
        lambda: cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger),
        lambda r: r.get("Description") == "escalated",
    )
    want_limits["Periods"][0]["MaxInvocationsPerProfile"] = 5
    assert (after["EventTriggerLimits"], after["CreatedAt"]) == (want_limits, got["CreatedAt"]), (
        f"after the update the trigger reads limits {after['EventTriggerLimits']!r}, "
        f"created {after['CreatedAt']!r} (was {got['CreatedAt']!r})"
    )

    # Child before parent: dropping the trigger deletes it while its domain still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, trigger, "escalated", 5, with_trigger=False))
    status = wait_stack(cf, stack_id, timeout_s=600)
    assert status == "UPDATE_COMPLETE", f"trigger-removing update ended {status!r}"
    until_raises(lambda: cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger))
    trigger_gone = ("ResourceNotFoundException", f"Event trigger with name {trigger} not found")
    expect_error(lambda: cp.get_event_trigger(DomainName=domain, EventTriggerName=trigger),
                 *trigger_gone)
    assert cp.get_domain(DomainName=domain)["DomainName"] == domain, "the domain went with the trigger"

    delete_stack(cf, stack_id)
    until_raises(lambda: cp.get_domain(DomainName=domain))
    domain_gone = ("ResourceNotFoundException", f"Domain {domain} is not found")
    expect_error(lambda: cp.get_domain(DomainName=domain), *domain_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
