"""deploy-accessanalyzer-archive-rule-rename-replaces-the-rule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-accessanalyzer-archive-rule-rename-replaces-the-rule"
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

_NO_RULE = ("ResourceNotFoundException", "Archive rule not found")
_NO_ANALYZER = ("ResourceNotFoundException", "Analyzer not found")
_BUCKETS = {"resourceType": {"Eq": ["AWS::S3::Bucket"]}}


def _rule_template(analyzer, rule):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Host": {"Type": "AWS::AccessAnalyzer::Analyzer", "Properties": {
                "AnalyzerName": analyzer, "Type": "ACCOUNT",
            }},
            "Rule": {"Type": "AWS::AccessAnalyzer::ArchiveRule", "DependsOn": "Host",
                     "Properties": {"AnalyzerName": analyzer, "RuleName": rule,
                                    "Filter": _BUCKETS}},
        },
    })


def _rule_names(aa, analyzer):
    return sorted(r["ruleName"] for r in paginate(aa, "list_archive_rules", "archiveRules",
                                                   analyzerName=analyzer))


def _rule_change(described):
    """``(Action, Replacement, {(Name, RequiresRecreation)})`` for the Rule resource."""
    assert not described.get("NextToken"), "change set spans more than one page"
    rows = [c["ResourceChange"] for c in described["Changes"]
            if c["ResourceChange"]["LogicalResourceId"] == "Rule"]
    assert len(rows) == 1, f"expected one Rule change, got {described['Changes']!r}"
    names = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
             for d in rows[0].get("Details", []) if d["Target"]["Attribute"] == "Properties"}
    return rows[0]["Action"], rows[0].get("Replacement"), names


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """A new RuleName on an AWS::AccessAnalyzer::ArchiveRule replaces the archive rule.

    The change set marks RuleName RequiresRecreation Always; afterwards the analyzer holds only the
    new rule with the same filter, and the old name answers Archive rule not found.
    """
    cf = ctx.client("cloudformation")
    aa = ctx.client("accessanalyzer")
    stack = ctx.unique_name("sim2real-cfnaa-rrule-")
    analyzer = ctx.unique_name("sim2real-cfnaa-rrule-an-")
    old_rule = ctx.unique_name("sim2real-cfnaa-rrule-old-")
    new_rule = ctx.unique_name("sim2real-cfnaa-rrule-new-")

    # The stack's ACCOUNT analyzer can be created only while no other holds the Region's slot.
    taken = paginate(aa, "list_analyzers", "analyzers", type="ACCOUNT")
    assert not taken, f"precondition: {len(taken)} ACCOUNT analyzer(s) hold the slot"

    stack_id = create_stack(ctx, cf, stack, _rule_template(analyzer, old_rule))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = aa.get_archive_rule(analyzerName=analyzer, ruleName=old_rule)["archiveRule"]
    want_filter = {"resourceType": {"eq": ["AWS::S3::Bucket"]}}
    assert first["filter"] == want_filter, f"rule filter {first['filter']!r}"
    names = until(lambda: _rule_names(aa, analyzer), lambda n: old_rule in n)
    assert names == [old_rule], f"rules before the rename {names!r}"

    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-rule-rename", ChangeSetType="UPDATE",
        TemplateBody=_rule_template(analyzer, new_rule),
    )["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    preview = _rule_change(described)
    assert preview == ("Modify", "True", {("RuleName", "Always")}), (
        f"a RuleName change previews as {preview!r}"
    )
    host_rows = [c for c in described["Changes"]
                 if c["ResourceChange"]["LogicalResourceId"] == "Host"]
    assert host_rows == [], f"renaming the rule also changes the analyzer: {host_rows!r}"

    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = aa.get_archive_rule(analyzerName=analyzer, ruleName=new_rule)["archiveRule"]
    assert second["filter"] == want_filter, f"renamed rule filter {second['filter']!r}"
    until_raises(lambda: aa.get_archive_rule(analyzerName=analyzer, ruleName=old_rule))
    expect_error(lambda: aa.get_archive_rule(analyzerName=analyzer, ruleName=old_rule), *_NO_RULE)
    names = until(lambda: _rule_names(aa, analyzer), lambda n: old_rule not in n and new_rule in n)
    assert names == [new_rule], f"rules after the rename {names!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: aa.get_analyzer(analyzerName=analyzer))
    expect_error(lambda: aa.get_analyzer(analyzerName=analyzer), *_NO_ANALYZER)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
