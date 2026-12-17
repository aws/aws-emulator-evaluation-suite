"""deploy-webacl-update-adding-a-rule-with-a-duplicate-name-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-update-adding-a-rule-with-a-duplicate-name-rejected-and-rolled-back"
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


#: WAFv2's duplicate-item refusal of the second rule's name, request ids and tokens masked.
_REASON = re.compile(
    r'^Resource handler returned message: "Error reason: You have duplicated some of the '
    r"information in the parameter\., field: RULE, parameter: deny-first-path "
    r"\(Service: Wafv2, Status Code: 400, Request ID: [0-9a-f-]{36}\) "
    r'\(SDK Attempt Count: \d+\)" '
    r"\(RequestToken: [0-9a-f-]{36}, HandlerErrorCode: InvalidRequest\)$"
)


def _rules(waf, acl, acl_id):
    return [(r["Name"], r["Priority"])
            for r in waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=acl_id)["WebACL"]["Rules"]]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update adding a web ACL rule that reuses an existing rule's name is refused.

    The stack rolls back with the web ACL still holding its one rule; the same update with a
    distinct name then applies both rules to the same web ACL.
    """
    cf = ctx.client("cloudformation")
    waf = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-wafdup-")
    acl = ctx.unique_name("sim2real-xsvc-wafdup-acl-")
    first = _rule("deny-first-path", 0, "/sim-first/")

    stack_id = create_stack(ctx, cf, stack, _template(acl, [first]))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    acl_id = before["AclId"]
    assert _ID_RE.match(acl_id), f"GetAtt Id {acl_id!r} is not a web ACL id"
    assert _rules(waf, acl, acl_id) == [("deny-first-path", 0)], "created rules differ"

    clash = _rule("deny-first-path", 1, "/sim-second/")
    cf.update_stack(StackName=stack_id, TemplateBody=_template(acl, [first, clash]))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"duplicate-name update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Acl" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(reasons) == 1 and _REASON.match(reasons[0]), (
        f"UPDATE_FAILED reasons {reasons!r} do not match {_REASON.pattern!r}"
    )
    assert stack_outputs(cf, stack_id) == before, "outputs changed across the refused update"
    assert _rules(waf, acl, acl_id) == [("deny-first-path", 0)], (
        f"after the refused update the web ACL holds {_rules(waf, acl, acl_id)!r}"
    )

    distinct = _rule("deny-second-path", 1, "/sim-second/")
    cf.update_stack(StackName=stack_id, TemplateBody=_template(acl, [first, distinct]))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "UPDATE_COMPLETE", f"distinct-name update ended {status!r}"
    assert stack_outputs(cf, stack_id)["AclId"] == acl_id, "the web ACL was replaced"
    assert _rules(waf, acl, acl_id) == [("deny-first-path", 0), ("deny-second-path", 1)], (
        f"after the distinct-name update the web ACL holds {_rules(waf, acl, acl_id)!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=acl_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
