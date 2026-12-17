"""deploy-quicksight-template-definition-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-template-definition-round-trip-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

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


def expect_error(fn, code, message, undo=None, masks=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``(value, placeholder)`` in
    ``masks`` substituted into the returned message first so no run-specific value is compared.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message")
        for value, placeholder in masks:
            text = text.replace(value, placeholder) if isinstance(text, str) else text
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the QuickSight subscription, the template, then run(). ----

_SUBSCRIBED = ("ACCOUNT_CREATED", "ENABLED")
_UNSUBSCRIBED = (None, "UNSUBSCRIBED")


def _qs_status(qs, account):
    """DescribeAccountSubscription's status, or None for an account that has no subscription."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    return info.get("AccountSubscriptionStatus")


def _qs_wait(ctx, qs, account, wanted, cap_s):
    """Poll the subscription every 2 s until its status is in ``wanted``, within the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else min(cap_s, left))
    status = _qs_status(qs, account)
    while status not in wanted:
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription is still {status!r}")
        time.sleep(2)
        status = _qs_status(qs, account)
    return status


def _qs_unsubscribe(ctx, qs, account):
    """Turn termination protection off, delete the subscription, wait for UNSUBSCRIBED."""
    status = _qs_wait(ctx, qs, account, (*_UNSUBSCRIBED, *_SUBSCRIBED,
                                         "ACCOUNT_CREATION_FAILED", "UNSUBSCRIBE_IN_PROGRESS"), 300)
    if status in _UNSUBSCRIBED:
        return
    if status in _SUBSCRIBED:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if status != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _qs_wait(ctx, qs, account, _UNSUBSCRIBED, 900)


def _qs_subscribe_if_absent(ctx, qs, account):
    """Use the account's QuickSight subscription; make one (cancelled at the end) when it has none."""
    status = _qs_status(qs, account)
    if status in _SUBSCRIBED:
        return
    if status == "UNSUBSCRIBE_IN_PROGRESS":
        _qs_wait(ctx, qs, account, _UNSUBSCRIBED, 900)
    qs.create_account_subscription(
        AwsAccountId=account, AccountName=ctx.unique_name("sim2real-qs-tpl-"),
        NotificationEmail="quicksight-templates@example.com", AuthenticationMethod="IAM_ONLY",
        Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda: _qs_unsubscribe(ctx, qs, account))
    status = _qs_wait(ctx, qs, account, (*_SUBSCRIBED, "ACCOUNT_CREATION_FAILED"), 600)
    assert status in _SUBSCRIBED, f"QuickSight subscription ended {status!r}"


def _template(template_id, name, version_note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Report": {"Type": "AWS::QuickSight::Template", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "TemplateId": template_id,
            "Name": name,
            "VersionDescription": version_note,
            "Definition": {
                "DataSetConfigurations": [{
                    "Placeholder": "shipments",
                    "DataSetSchema": {"ColumnSchemaList": [
                        {"Name": "depot", "DataType": "STRING"},
                        {"Name": "parcels", "DataType": "INTEGER"},
                    ]},
                }],
                "Sheets": [{"SheetId": "overview", "Name": "Overview"}],
            },
            "Tags": [{"Key": "sim2real-report", "Value": template_id}],
        }}},
        "Outputs": {
            "TemplateRef": {"Value": {"Ref": "Report"}},
            "TemplateArn": {"Value": {"Fn::GetAtt": ["Report", "Arn"]}},
        },
    })


def _listed(qs, account, template_id):
    rows = paginate(qs, "list_templates", "TemplateSummaryList", AwsAccountId=account)
    return [t for t in rows if t.get("TemplateId") == template_id]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight template reads back through QuickSight with its definition.

    Name, placeholder schema, sheet, tags, Ref and GetAtt match; an update adds version 2, and
    deleting the stack removes the template.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    account = ctx.account
    _qs_subscribe_if_absent(ctx, qs, account)

    stack = ctx.unique_name("sim2real-cfnqs-tpl-")
    template_id = ctx.unique_name("sim2real-cfnqs-tpl-id-")
    name = "Depot shipments"
    stack_id = create_stack(ctx, cf, stack, _template(template_id, name, "first cut"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{account}:template/{template_id}"

    listed = until(lambda: _listed(qs, account, template_id), bool)
    assert [t.get("Name") for t in listed] == [name], f"ListTemplates {listed!r}"
    assert out["TemplateRef"] == f"{account}|{template_id}", f"Ref {out['TemplateRef']!r}"

    got = qs.describe_template(AwsAccountId=account, TemplateId=template_id)["Template"]
    assert (out["TemplateArn"], got["Arn"]) == (arn, arn), (
        f"GetAtt Arn {out['TemplateArn']!r}, service Arn {got['Arn']!r}, expected {arn!r}"
    )
    version = got["Version"]
    seen = (got.get("Name"), version.get("VersionNumber"), version.get("Status"),
            version.get("Description"))
    assert seen == (name, 1, "CREATION_SUCCESSFUL", "first cut"), f"DescribeTemplate {seen!r}"
    defn = qs.describe_template_definition(AwsAccountId=account, TemplateId=template_id)
    configs = [(c.get("Placeholder"),
                [(col.get("Name"), col.get("DataType"))
                 for col in c.get("DataSetSchema", {}).get("ColumnSchemaList", [])])
               for c in defn["Definition"]["DataSetConfigurations"]]
    assert configs == [("shipments", [("depot", "STRING"), ("parcels", "INTEGER")])], (
        f"placeholders {configs!r}"
    )
    sheets = [(s.get("SheetId"), s.get("Name")) for s in defn["Definition"].get("Sheets", [])]
    assert sheets == [("overview", "Overview")], f"sheets {sheets!r}"
    tag_rows = qs.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert {t["Key"]: t["Value"] for t in tag_rows} == {
        "sim2real": stack, "sim2real-report": template_id}, f"tags {tag_rows!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(template_id, name, "second cut"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    versions = until(
        lambda: paginate(qs, "list_template_versions", "TemplateVersionSummaryList",
                         AwsAccountId=account, TemplateId=template_id),
        lambda rows: len(rows) == 2,
    )
    summary = sorted((v.get("VersionNumber"), v.get("Description")) for v in versions)
    assert summary == [(1, "first cut"), (2, "second cut")], f"versions {summary!r}"
    latest = qs.describe_template(AwsAccountId=account, TemplateId=template_id)["Template"]
    assert (latest["Version"].get("VersionNumber"), latest.get("CreatedTime")) == (
        2, got.get("CreatedTime")), f"after update the template reads {latest!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_template(AwsAccountId=account, TemplateId=template_id))
    gone = ("ResourceNotFoundException", "Template <template-arn> is not found")
    expect_error(lambda: qs.describe_template(AwsAccountId=account, TemplateId=template_id), *gone,
                 masks=((arn, "<template-arn>"),))
    assert _listed(qs, account, template_id) == [], "the deleted template is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
