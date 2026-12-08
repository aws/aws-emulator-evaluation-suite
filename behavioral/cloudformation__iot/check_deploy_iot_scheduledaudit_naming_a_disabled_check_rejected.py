"""deploy-iot-scheduledaudit-naming-a-disabled-check-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-scheduledaudit-naming-a-disabled-check-rejected"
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

_ENABLED = "CA_CERTIFICATE_EXPIRING_CHECK"
_DISABLED = "CONFLICTING_CLIENT_IDS_CHECK"
_REJECTED = (
    f"AuditCheckName={_DISABLED} should first be enabled in Account Audit Configuration for your"
    " account before it can be consumed by any scheduled audit (Service: Iot, Status Code: 400,"
    " Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _role_for_audits(ctx, iam):
    """A role AWS IoT may assume for audits, with read access to CA certificates only."""
    name = ctx.unique_name("sim2real-cfniotsan-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["iot:ListCACertificates", "iot:DescribeCACertificate"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="ca-reads", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="ca-reads"))
    return arn


def _put_back(iot, before):
    """Return the audit configuration to the state read at the start."""
    if not before.get("roleArn"):
        iot.delete_account_audit_configuration(deleteScheduledAudits=False)
        return
    kw = {"roleArn": before["roleArn"],
          "auditCheckConfigurations": before.get("auditCheckConfigurations", {})}
    if before.get("auditNotificationTargetConfigurations"):
        kw["auditNotificationTargetConfigurations"] = before["auditNotificationTargetConfigurations"]
    iot.update_account_audit_configuration(**kw)


def _template(name, check, day):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Audit": {"Type": "AWS::IoT::ScheduledAudit", "Properties": {
            "ScheduledAuditName": name, "Frequency": "MONTHLY", "DayOfMonth": day,
            "TargetCheckNames": [check]}}},
    })


def _named(iot, name):
    return [r["scheduledAuditName"] for r in
            paginate(iot, "list_scheduled_audits", "scheduledAudits")
            if r["scheduledAuditName"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:iot-audit-configuration")
def run(ctx) -> None:
    """A stack's IoT scheduled audit naming a check the account has not enabled fails and rolls back.

    The same template naming the enabled check deploys; the refused audit never exists in IoT.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _role_for_audits(ctx, iam)

    before = iot.describe_account_audit_configuration()
    iot.update_account_audit_configuration(
        roleArn=role_arn,
        auditCheckConfigurations={_ENABLED: {"enabled": True}, _DISABLED: {"enabled": False}})
    ctx.on_cleanup(lambda: _put_back(iot, before))
    checks = iot.describe_account_audit_configuration()["auditCheckConfigurations"]
    states = {c: checks[c].get("enabled") for c in (_ENABLED, _DISABLED)}
    assert states == {_ENABLED: True, _DISABLED: False}, f"audit checks read {states!r}"

    # A day far from today keeps the control's schedule from starting an audit.
    day = str((datetime.datetime.now(datetime.timezone.utc).day + 13) % 28 + 1)

    good = ctx.unique_name("sim2real-cfniotsan-ok-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfniotsan-okstack-"),
                           _template(good, _ENABLED, day))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    read = iot.describe_scheduled_audit(scheduledAuditName=good)
    assert (read["scheduledAuditName"], read["targetCheckNames"]) == (good, [_ENABLED]), (
        f"control audit reads {read!r}"
    )

    bad = ctx.unique_name("sim2real-cfniotsan-bad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfniotsan-badstack-"),
                          _template(bad, _DISABLED, day))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Audit")
    got = handler_reason(reason, ctx.account, bad)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    assert _named(iot, bad) == [], f"the refused audit is listed: {_named(iot, bad)!r}"
    expect_error(lambda: iot.describe_scheduled_audit(scheduledAuditName=bad),
                 "ResourceNotFoundException", f"Resource scheduledAuditName={bad} was not found")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
