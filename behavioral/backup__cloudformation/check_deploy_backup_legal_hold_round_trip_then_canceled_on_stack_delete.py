"""deploy-backup-legal-hold-round-trip-then-canceled-on-stack-delete."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-backup-legal-hold-round-trip-then-canceled-on-stack-delete"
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

_TITLE = "hold declared in a template"
_CANCEL_REFUSED = (
    "InvalidResourceStateException",
    "Only ACTIVE legal holds can be canceled, the current state of provided legal hold is CANCELED.",
)
_DESCRIPTION = "preserves recovery points of one vault"


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _hold_template(vault_name, from_date, to_date, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vault": {"Type": "AWS::Backup::BackupVault", "Properties": {
                "BackupVaultName": vault_name,
            }},
            "Hold": {"Type": "AWS::Backup::LegalHold", "Properties": {
                "Title": _TITLE,
                "Description": _DESCRIPTION,
                "RecoveryPointSelection": {
                    "VaultNames": [{"Ref": "Vault"}],
                    "DateRange": {"FromDate": _iso(from_date), "ToDate": _iso(to_date)},
                },
                "Tags": [{"Key": "sim2real-hold", "Value": tag_value}],
            }},
        },
        "Outputs": {
            "HoldRef": {"Value": {"Ref": "Hold"}},
            "HoldId": {"Value": {"Fn::GetAtt": ["Hold", "LegalHoldId"]}},
            "HoldArn": {"Value": {"Fn::GetAtt": ["Hold", "Arn"]}},
        },
    })


def _listed(backup, hold_arn):
    return [h for h in paginate(backup, "list_legal_holds", "LegalHolds")
            if h["LegalHoldArn"] == hold_arn]


def _vault_listed(backup, vault_name):
    return [v["BackupVaultName"] for v in paginate(backup, "list_backup_vaults", "BackupVaultList")
            if v["BackupVaultName"] == vault_name]


def _failures(cf, stack_id):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation legal hold on a stack vault reads back through Backup with its selection.

    A tag update keeps the same hold; deleting the stack cancels the hold and removes the vault.
    """
    cf = ctx.client("cloudformation")
    backup = ctx.client("backup")
    stack = ctx.unique_name("sim2real-cfnlh-rt-")
    vault = ctx.unique_name("sim2real-cfnlh-rt-v-")
    # The range is whole seconds and ends in the past: a future ToDate is refused.
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    from_date = now - datetime.timedelta(days=7)
    to_date = now - datetime.timedelta(minutes=5)

    stack_id = create_stack(ctx, cf, stack, _hold_template(vault, from_date, to_date, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    hold_arn = f"arn:{partition}:backup:{ctx.region}:{ctx.account}:legal-hold:{out['HoldId']}"
    assert (out["HoldRef"], out["HoldArn"]) == (hold_arn, hold_arn), (
        f"Ref {out['HoldRef']!r} and GetAtt Arn {out['HoldArn']!r}, expected {hold_arn!r}"
    )

    # Ref against an independent paginated ListLegalHolds, polled until the hold is ACTIVE there.
    listed = until(lambda: _listed(backup, hold_arn),
                   lambda rows: [r["Status"] for r in rows] == ["ACTIVE"])
    got = (listed[0]["LegalHoldId"], listed[0]["Title"], listed[0]["Description"])
    assert got == (out["HoldId"], _TITLE, _DESCRIPTION), f"ListLegalHolds row {listed[0]!r}"

    hold = backup.get_legal_hold(LegalHoldId=out["HoldId"])
    got = (hold["LegalHoldArn"], hold["Title"], hold["Description"], hold["Status"])
    assert got == (hold_arn, _TITLE, _DESCRIPTION, "ACTIVE"), f"GetLegalHold {got!r}"
    selection = hold["RecoveryPointSelection"]
    assert selection.get("VaultNames") == [vault], f"selection vaults {selection!r}"
    dates = (selection["DateRange"]["FromDate"], selection["DateRange"]["ToDate"])
    assert dates == (from_date, to_date), (
        f"selection range {dates!r}, expected {(from_date, to_date)!r}"
    )
    assert _vault_listed(backup, vault) == [vault], "the stack's vault is not listed by Backup"
    # The template tag, the stack tag and CloudFormation's system tags all land on the hold.
    system_tags = {"aws:cloudformation:logical-id": "Hold", "aws:cloudformation:stack-id": stack_id,
                   "aws:cloudformation:stack-name": stack, "sim2real": stack}
    hold_tags = backup.list_tags(ResourceArn=hold_arn)["Tags"]
    assert hold_tags == {**system_tags, "sim2real-hold": "first"}, f"tags {hold_tags!r}"

    # Tags update in place: the same hold id, still ACTIVE, carries the new value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_hold_template(vault, from_date, to_date, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}: {_failures(cf, stack_id)!r}"
    assert stack_outputs(cf, stack_id)["HoldId"] == out["HoldId"], "the update replaced the hold"
    hold_tags = until(lambda: backup.list_tags(ResourceArn=hold_arn)["Tags"],
                      lambda t: t.get("sim2real-hold") != "first")
    assert hold_tags == {**system_tags, "sim2real-hold": "second"}, f"tags {hold_tags!r}"
    kept = backup.get_legal_hold(LegalHoldId=out["HoldId"])
    kept_sel = kept["RecoveryPointSelection"]
    got = (kept["Title"], kept["Description"], kept["Status"], kept_sel.get("VaultNames"),
           kept_sel["DateRange"]["FromDate"], kept_sel["DateRange"]["ToDate"])
    assert got == (_TITLE, _DESCRIPTION, "ACTIVE", [vault], from_date, to_date), (
        f"hold after the tag update reads {got!r}"
    )

    # A legal hold has no delete: the stack delete cancels it, and the vault goes with the stack.
    delete_stack(cf, stack_id)
    final = until(lambda: backup.get_legal_hold(LegalHoldId=out["HoldId"]),
                  lambda h: h["Status"] == "CANCELED")
    got = (final["LegalHoldArn"], final["Title"], "CancellationDate" in final)
    assert got == (hold_arn, _TITLE, True), f"canceled hold reads {got!r}"
    expect_error(
        lambda: backup.cancel_legal_hold(LegalHoldId=out["HoldId"], CancelDescription="again"),
        *_CANCEL_REFUSED,
    )
    gone = until(lambda: _vault_listed(backup, vault), lambda v: v == [])
    assert gone == [], f"ListBackupVaults still lists the stack's vault: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
