"""deploy-backup-legal-hold-future-to-date-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-backup-legal-hold-future-to-date-rejected"
GROUP = "deploy"
SERVICES = ["backup", "cloudformation"]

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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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

_REJECTED = (
    "Date Range Selection is invalid: To date can not be future date. Response body: "
    '{"Code":"ERROR_4124","Context":"To date can not be future date","Type":null} '
    "(Service: Backup; Operation: CreateLegalHold; Status Code: 400; "
    "Error Code: InvalidParameterValueException; Request ID: <id>)",
    "InvalidRequest",
)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _template(vault_name, title, from_date, to_date):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vault": {"Type": "AWS::Backup::BackupVault", "Properties": {
                "BackupVaultName": vault_name,
            }},
            "Hold": {"Type": "AWS::Backup::LegalHold", "Properties": {
                "Title": title,
                "Description": "range check for a template hold",
                "RecoveryPointSelection": {
                    "VaultNames": [{"Ref": "Vault"}],
                    "DateRange": {"FromDate": _iso(from_date), "ToDate": _iso(to_date)},
                },
            }},
        },
        "Outputs": {"HoldId": {"Value": {"Fn::GetAtt": ["Hold", "LegalHoldId"]}}},
    })


def _holds_titled(backup, title):
    return [h for h in paginate(backup, "list_legal_holds", "LegalHolds") if h["Title"] == title]


def _vault_listed(backup, vault_name):
    return [v["BackupVaultName"] for v in paginate(backup, "list_backup_vaults", "BackupVaultList")
            if v["BackupVaultName"] == vault_name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation legal hold whose date range ends in the future fails and rolls back.

    Backup refuses the future ToDate and no hold carries its title; a past ToDate deploys.
    """
    cf = ctx.client("cloudformation")
    backup = ctx.client("backup")
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    from_date = now - datetime.timedelta(days=3)
    good_vault = ctx.unique_name("sim2real-cfnlh-fd-gv-")
    good_title = ctx.unique_name("sim2real-cfnlh-fd-good-")
    bad_vault = ctx.unique_name("sim2real-cfnlh-fd-bv-")
    bad_title = ctx.unique_name("sim2real-cfnlh-fd-bad-")

    # Positive control: the same template with ToDate in the past.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlh-fd-goodstack-"), _template(
        good_vault, good_title, from_date, now - datetime.timedelta(minutes=5)))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    hold = backup.get_legal_hold(LegalHoldId=stack_outputs(cf, good_id)["HoldId"])
    assert (hold["Title"], hold["Status"]) == (good_title, "ACTIVE"), (
        f"control hold reads {(hold['Title'], hold['Status'])!r}"
    )
    # The title listing finds the control hold, so its empty read for the refused title is real.
    rows = until(lambda: _holds_titled(backup, good_title),
                 lambda r: [h["Status"] for h in r] == ["ACTIVE"])
    assert [(h["LegalHoldId"], h["Status"]) for h in rows] == [(hold["LegalHoldId"], "ACTIVE")], (
        f"ListLegalHolds rows for the control title: {len(rows)}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlh-fd-badstack-"), _template(
        bad_vault, bad_title, from_date, now + datetime.timedelta(days=2)))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Hold")
    got = handler_reason(reason, ctx.account, bad_title, bad_vault)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refused create left no hold with the bad title, and the rollback removed its vault.
    assert _holds_titled(backup, bad_title) == [], "a hold with the refused title is listed"
    gone = until(lambda: _vault_listed(backup, bad_vault), lambda v: v == [])
    assert gone == [], f"the rolled-back vault is still listed: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
