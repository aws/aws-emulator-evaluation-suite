"""deploy-iot-scheduledaudit-round-trip-update-pins-its-check-then-delete."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-scheduledaudit-round-trip-update-pins-its-check-then-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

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

_AUDITED = "DEVICE_CERTIFICATE_EXPIRING_CHECK"
_WEEKDAYS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")


def _audit_role(ctx, iam):
    """An IoT-assumable role holding only the reads the audited check performs."""
    name = ctx.unique_name("sim2real-cfniotsa-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["iot:ListCertificates", "iot:DescribeCertificate"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="audit-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="audit-reads"))
    return arn


def _restore_audit(iot, prior):
    """Put the account audit configuration back to what it read before the check."""
    if not prior.get("roleArn"):
        iot.delete_account_audit_configuration(deleteScheduledAudits=False)
        return
    kw = {"roleArn": prior["roleArn"],
          "auditCheckConfigurations": prior.get("auditCheckConfigurations", {})}
    if prior.get("auditNotificationTargetConfigurations"):
        kw["auditNotificationTargetConfigurations"] = prior["auditNotificationTargetConfigurations"]
    iot.update_account_audit_configuration(**kw)


def _template(name, schedule):
    props = {"ScheduledAuditName": name, "TargetCheckNames": [_AUDITED],
             "Tags": [{"Key": "sim2real-audit", "Value": name}]}
    props.update(schedule)
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Audit": {"Type": "AWS::IoT::ScheduledAudit", "Properties": props}},
        "Outputs": {
            "AuditRef": {"Value": {"Ref": "Audit"}},
            "AuditArn": {"Value": {"Fn::GetAtt": ["Audit", "ScheduledAuditArn"]}},
        },
    })


def _listed(iot, name):
    rows = paginate(iot, "list_scheduled_audits", "scheduledAudits")
    return [(r["scheduledAuditName"], r["scheduledAuditArn"], r["frequency"]) for r in rows
            if r["scheduledAuditName"] == name]


def _schedule_fields(described):
    return {k: described.get(k) for k in ("frequency", "dayOfMonth", "dayOfWeek",
                                          "targetCheckNames", "scheduledAuditName")}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control", "resource:account-singleton:iot-audit-configuration")
def run(ctx) -> None:
    """A stack's IoT scheduled audit reads back through IoT, updates in place, and pins its check.

    While it exists the audited check cannot be disabled; deleting the stack removes the audit.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _audit_role(ctx, iam)

    prior = iot.describe_account_audit_configuration()
    iot.update_account_audit_configuration(
        roleArn=role_arn, auditCheckConfigurations={_AUDITED: {"enabled": True}})
    ctx.on_cleanup(lambda: _restore_audit(iot, prior))

    # A day far from today keeps the schedule from starting an audit while the stack lives.
    today = datetime.datetime.now(datetime.timezone.utc)
    day_of_month = str((today.day + 13) % 28 + 1)
    day_of_week = _WEEKDAYS[(today.weekday() + 3) % 7]

    name = ctx.unique_name("sim2real-cfniotsa-")
    stack = ctx.unique_name("sim2real-cfniotsa-stack-")
    stack_id = create_stack(ctx, cf, stack, _template(
        name, {"Frequency": "MONTHLY", "DayOfMonth": day_of_month}))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:scheduledaudit/{name}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Audit")["StackResourceDetail"]["PhysicalResourceId"]
    assert (out["AuditRef"], physical) == (name, name), (
        f"Ref {out['AuditRef']!r}, physical id {physical!r}, expected the audit name {name!r}"
    )

    listed = until(lambda: _listed(iot, name), bool)
    assert listed == [(name, arn, "MONTHLY")], f"ListScheduledAudits rows {listed!r}"
    described = iot.describe_scheduled_audit(scheduledAuditName=name)
    assert out["AuditArn"] == described["scheduledAuditArn"] == arn, (
        f"GetAtt {out['AuditArn']!r}, DescribeScheduledAudit {described['scheduledAuditArn']!r},"
        f" expected {arn!r}"
    )
    want = {"frequency": "MONTHLY", "dayOfMonth": day_of_month, "dayOfWeek": None,
            "targetCheckNames": [_AUDITED], "scheduledAuditName": name}
    got = _schedule_fields(described)
    assert got == want, f"scheduled audit reads {got!r}, expected {want!r}"
    audit_tags = {t["Key"]: t["Value"] for t in paginate(
        iot, "list_tags_for_resource", "tags", resourceArn=arn)}
    want_tags = {"sim2real-audit": name, "sim2real": stack,
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Audit"}
    assert audit_tags == want_tags, f"tags {audit_tags!r}, expected {want_tags!r}"

    # The use: a check a scheduled audit names cannot be switched off under it.
    in_use = (
        "InvalidRequestException",
        f"An audit check: {_AUDITED} that is being disabled in this request is part of"
        " targetCheckNames for one or more scheduledAudits in this account. Please remove this"
        " check from all scheduledAudits before disabling it for this account",
    )
    expect_error(lambda: iot.update_account_audit_configuration(
        auditCheckConfigurations={_AUDITED: {"enabled": False}}), *in_use)
    enabled = iot.describe_account_audit_configuration()["auditCheckConfigurations"][_AUDITED]
    assert enabled.get("enabled") is True, f"the refused disable changed the check: {enabled!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        name, {"Frequency": "WEEKLY", "DayOfWeek": day_of_week}))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"schedule update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    # In place: the audit's rows are one create then one update, with no replacement or delete.
    audit_rows = decisive_rows(stack_events(cf, stack_id), "Audit")
    want_rows = [("Audit", "CREATE_COMPLETE"), ("Audit", "UPDATE_COMPLETE")]
    assert audit_rows == want_rows, f"Audit resource rows {audit_rows!r}, expected {want_rows!r}"
    after = until(lambda: _schedule_fields(iot.describe_scheduled_audit(scheduledAuditName=name)),
                  lambda r: r["frequency"] == "WEEKLY")
    want = {"frequency": "WEEKLY", "dayOfMonth": None, "dayOfWeek": day_of_week,
            "targetCheckNames": [_AUDITED], "scheduledAuditName": name}
    assert after == want, f"after the update the audit reads {after!r}, expected {want!r}"
    assert _listed(iot, name) == [(name, arn, "WEEKLY")], "the update replaced the audit"

    delete_stack(cf, stack_id)
    until_raises(lambda: iot.describe_scheduled_audit(scheduledAuditName=name))
    gone = ("ResourceNotFoundException", f"Resource scheduledAuditName={name} was not found")
    expect_error(lambda: iot.describe_scheduled_audit(scheduledAuditName=name), *gone)
    assert _listed(iot, name) == [], f"the deleted audit still lists: {_listed(iot, name)!r}"
    # With the audit gone the same disable is accepted.
    iot.update_account_audit_configuration(auditCheckConfigurations={_AUDITED: {"enabled": False}})
    enabled = iot.describe_account_audit_configuration()["auditCheckConfigurations"][_AUDITED]
    assert enabled.get("enabled") is False, f"the disable did not land: {enabled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
