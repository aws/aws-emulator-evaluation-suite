"""deploy-webacl-update-adding-a-rule-keeps-identity-and-orders-rules-by-priority."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-update-adding-a-rule-keeps-identity-and-orders-rules-by-priority"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
#: A stack create or update of one web ACL settles in about a minute; this only stops a hung poll.
_STACK_WAIT_S = 600.0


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


_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GONE = (
    "WAFNonexistentItemException",
    "AWS WAF couldn’t perform the operation because your resource doesn’t exist.",
)


def _wait_s(ctx, cap_s):
    """A wait's timeout: ``cap_s`` bounded by the check's remaining time, never below 30 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 30.0))


def _rule(name, priority, path):
    """A blocking rule matching requests whose URI path starts with ``path``."""
    return {
        "Name": name,
        "Priority": priority,
        "Action": {"Block": {}},
        "Statement": {"ByteMatchStatement": {
            "FieldToMatch": {"UriPath": {}},
            "PositionalConstraint": "STARTS_WITH",
            "SearchString": path,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": False,
                             "CloudWatchMetricsEnabled": False, "MetricName": name},
    }


def _template(acl_name, rules):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
            "Name": acl_name,
            "Scope": "REGIONAL",
            "DefaultAction": {"Allow": {}},
            "Rules": rules,
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": acl_name},
        }}},
        "Outputs": {
            "AclRef": {"Value": {"Ref": "Acl"}},
            "AclArn": {"Value": {"Fn::GetAtt": ["Acl", "Arn"]}},
            "AclId": {"Value": {"Fn::GetAtt": ["Acl", "Id"]}},
            "AclLabels": {"Value": {"Fn::GetAtt": ["Acl", "LabelNamespace"]}},
        },
    })


def _as_read(statement):
    """``statement`` as GetWebACL returns it: a ByteMatch SearchString is a blob (bytes)."""
    read = json.loads(json.dumps(statement))
    read["ByteMatchStatement"]["SearchString"] = statement["ByteMatchStatement"][
        "SearchString"].encode()
    return read


def _listed(waf, name):
    """Every regional ListWebACLs summary named ``name``, across all pages."""
    found, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = waf.list_web_acls(**kw)
        found += [a for a in page.get("WebACLs", []) if a["Name"] == name]
        if not page.get("NextMarker"):
            return found
        kw["NextMarker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update adding a second rule to a regional web ACL updates it in place.

    Ref, Arn and Id are unchanged; GetWebACL holds both rules at their priorities under a new
    LockToken, and its Capacity grows; the stack delete removes the web ACL.
    """
    cf = ctx.client("cloudformation")
    waf = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-wafupd-")
    acl = ctx.unique_name("sim2real-xsvc-wafupd-acl-")
    first = _rule("deny-first-path", 0, "/sim-first/")
    second = _rule("deny-second-path", 1, "/sim-second/")

    stack_id = create_stack(ctx, cf, stack, _template(acl, [first]))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    acl_id = before["AclId"]
    assert _ID_RE.match(acl_id), f"GetAtt Id {acl_id!r} is not a web ACL id"
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{acl}/{acl_id}"
    assert before["AclArn"] == arn, f"GetAtt Arn {before['AclArn']!r}, expected {arn!r}"
    assert before["AclRef"] == f"{acl}|{acl_id}|REGIONAL", f"Ref {before['AclRef']!r}"
    listed = until(lambda: _listed(waf, acl), bool, _wait_s(ctx, 90.0))
    assert [(a["Id"], a["ARN"]) for a in listed] == [(acl_id, arn)], f"ListWebACLs {listed!r}"

    got = waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=acl_id)
    one = got["WebACL"]
    token_before = got["LockToken"]
    assert _ID_RE.match(token_before), f"LockToken {token_before!r} is not a lock token"
    assert [(r["Name"], r["Priority"]) for r in one["Rules"]] == [("deny-first-path", 0)], (
        f"created web ACL rules {one['Rules']!r}"
    )
    assert one["Rules"][0]["Statement"] == _as_read(first["Statement"]), (
        f"created rule statement {one['Rules'][0]['Statement']!r}"
    )

    # The second rule is listed first in the template; each rule keeps its own Priority.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(acl, [second, first]))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    keep = ("AclRef", "AclArn", "AclId")
    assert {k: after[k] for k in keep} == {k: before[k] for k in keep}, (
        f"identity changed across the update: {before!r} -> {after!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Acl")
    assert ("Acl", "UPDATE_COMPLETE") in rows and rows.count(("Acl", "CREATE_COMPLETE")) == 1, (
        f"the web ACL was not updated in place: {rows!r}"
    )

    got = waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=acl_id)
    two = got["WebACL"]
    assert (two["Id"], two["ARN"]) == (acl_id, arn), f"GetWebACL identity {two['Id']!r}"
    by_priority = sorted((r["Priority"], r["Name"]) for r in two["Rules"])
    assert by_priority == [(0, "deny-first-path"), (1, "deny-second-path")], (
        f"updated web ACL rules {two['Rules']!r}"
    )
    added = [r["Statement"] for r in two["Rules"] if r["Name"] == "deny-second-path"]
    assert added == [_as_read(second["Statement"])], f"added rule statement {added!r}"
    assert _ID_RE.match(got["LockToken"]) and got["LockToken"] != token_before, (
        f"LockToken after the update {got['LockToken']!r}, before {token_before!r}"
    )
    labels = f"awswaf:{ctx.account}:webacl:{acl}:"
    assert (after["AclLabels"], two["LabelNamespace"]) == (labels, labels), (
        f"GetAtt LabelNamespace {after['AclLabels']!r}, GetWebACL {two['LabelNamespace']!r}"
    )
    assert two["Capacity"] > one["Capacity"], (
        f"capacity {one['Capacity']!r} -> {two['Capacity']!r} after adding a rule"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=acl_id), *_GONE)
    remaining = until(lambda: _listed(waf, acl), lambda r: r == [], _wait_s(ctx, 90.0))
    assert remaining == [], f"ListWebACLs after the delete: expected [], got {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
