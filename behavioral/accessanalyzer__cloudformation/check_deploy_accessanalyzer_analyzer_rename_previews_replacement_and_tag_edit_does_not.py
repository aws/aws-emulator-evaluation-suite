"""deploy-accessanalyzer-analyzer-rename-previews-replacement-and-tag-edit-does-not."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-accessanalyzer-analyzer-rename-previews-replacement-and-tag-edit-does-not"
GROUP = "deploy"
SERVICES = ["accessanalyzer", "cloudformation"]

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


# ---- Check-specific ----

_MISSING = ("ResourceNotFoundException", "Analyzer not found")


def _named_template(analyzer_name, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Watcher": {"Type": "AWS::AccessAnalyzer::Analyzer", "Properties": {
            "AnalyzerName": analyzer_name,
            "Type": "ACCOUNT",
            "Tags": [{"Key": "sim2real-label", "Value": label}],
        }}},
    })


def _preview(cf, stack_id, label, body):
    """An UPDATE change set for ``body``, polled until CloudFormation finishes computing it."""
    change_set_id = cf.create_change_set(StackName=stack_id, ChangeSetName=label,
                                         ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set {label} ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    assert not described.get("NextToken"), f"change set {label} spans more than one page"
    return change_set_id, described


def _watcher_change(described):
    """``(Action, Replacement, {(Attribute, Name, RequiresRecreation)})`` of the Watcher row."""
    rows = [c["ResourceChange"] for c in described["Changes"]
            if c["ResourceChange"]["LogicalResourceId"] == "Watcher"]
    assert len(rows) == 1, f"expected exactly one Watcher change, got {rows!r}"
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation")) for d in rows[0].get("Details", [])}
    return rows[0]["Action"], rows[0].get("Replacement"), targets


def _label(aa, arn):
    return aa.list_tags_for_resource(resourceArn=arn)["tags"].get("sim2real-label")


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """A new AnalyzerName on an AWS::AccessAnalyzer::Analyzer previews as a replacement.

    The rename change set reports RequiresRecreation Always and changes nothing unexecuted; a tag
    edit previews as an in-place Modify and, executed, keeps the same analyzer ARN.
    """
    cf = ctx.client("cloudformation")
    aa = ctx.client("accessanalyzer")
    stack = ctx.unique_name("sim2real-cfnaa-rename-")
    name = ctx.unique_name("sim2real-cfnaa-rename-a-")
    renamed = ctx.unique_name("sim2real-cfnaa-rename-b-")

    # One ACCOUNT analyzer per account and Region: the stack's own needs the slot.
    occupied = paginate(aa, "list_analyzers", "analyzers", type="ACCOUNT")
    assert not occupied, f"precondition: {len(occupied)} ACCOUNT analyzer(s) hold the slot"

    stack_id = create_stack(ctx, cf, stack, _named_template(name, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    original = aa.get_analyzer(analyzerName=name)["analyzer"]
    assert (original["name"], original["type"]) == (name, "ACCOUNT"), f"analyzer {original!r}"
    arn = original["arn"]
    assert re.fullmatch(rf"arn:[^:]+:access-analyzer:{re.escape(ctx.region)}:{ctx.account}"
                        rf":analyzer/{re.escape(name)}", arn), f"analyzer ARN {arn!r}"
    resources = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    physical = [r["PhysicalResourceId"] for r in resources if r["LogicalResourceId"] == "Watcher"]
    assert physical == [arn], f"Watcher physical id {physical!r}, analyzer ARN {arn!r}"

    _, rename = _preview(cf, stack_id, "sim2real-rename", _named_template(renamed, "first"))
    got = _watcher_change(rename)
    assert got == ("Modify", "True", {("Properties", "AnalyzerName", "Always")}), (
        f"an AnalyzerName change previews as {got!r}"
    )

    retag_id, retag = _preview(cf, stack_id, "sim2real-retag", _named_template(name, "second"))
    action, replacement, targets = _watcher_change(retag)
    assert (action, replacement) == ("Modify", "False"), (
        f"a tag edit previews as {(action, replacement, targets)!r}"
    )
    assert all(t[2] == "Never" for t in targets) and targets, (
        f"a tag edit names a recreating target: {targets!r}"
    )

    # Neither preview changed anything: the stack and the analyzer are as created.
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"previewing moved the stack to {status!r}"
    expect_error(lambda: aa.get_analyzer(analyzerName=renamed), *_MISSING)
    assert _label(aa, arn) == "first", f"label before any execute: {_label(aa, arn)!r}"

    cf.execute_change_set(ChangeSetName=retag_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    kept = aa.get_analyzer(analyzerName=name)["analyzer"]
    assert (kept["arn"], kept["createdAt"]) == (arn, original["createdAt"]), (
        f"in-place tag edit changed the analyzer: {kept!r}"
    )
    label = until(lambda: _label(aa, arn), lambda v: v == "second")
    assert label == "second", f"label after the executed tag edit: {label!r}"
    expect_error(lambda: aa.get_analyzer(analyzerName=renamed), *_MISSING)

    delete_stack(cf, stack_id)
    until_raises(lambda: aa.get_analyzer(analyzerName=name))
    expect_error(lambda: aa.get_analyzer(analyzerName=name), *_MISSING)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
