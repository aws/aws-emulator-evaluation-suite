"""deploy-webacl-nested-logical-statements-keep-innermost-regex-text-transformation."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-nested-logical-statements-keep-innermost-regex-text-transformation"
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
_PATTERNS = ["^/sim-set/[0-9]+$"]


def _wait_s(ctx, cap_s):
    """A wait's timeout: ``cap_s`` bounded by the check's remaining time, never below 30 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 30.0))


def _byte_match(constraint, text):
    return {"ByteMatchStatement": {
        "FieldToMatch": {"UriPath": {}},
        "PositionalConstraint": constraint,
        "SearchString": text,
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
    }}


def _statement(set_arn):
    """Or > And > Not > Or > RegexMatch, each logical statement with at least two children."""
    innermost = {"OrStatement": {"Statements": [
        {"RegexMatchStatement": {
            "RegexString": "^/sim-[a-z]+/probe$",
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
        }},
        {"RegexPatternSetReferenceStatement": {
            "ARN": set_arn,
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "URL_DECODE"}],
        }},
    ]}}
    return {"OrStatement": {"Statements": [
        {"AndStatement": {"Statements": [
            {"NotStatement": {"Statement": innermost}},
            _byte_match("STARTS_WITH", "/sim-and/"),
        ]}},
        _byte_match("EXACTLY", "/sim-or"),
    ]}}


def _template(acl_name, set_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Patterns": {"Type": "AWS::WAFv2::RegexPatternSet", "Properties": {
                "Name": set_name,
                "Scope": "REGIONAL",
                "RegularExpressionList": _PATTERNS,
            }},
            "Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
                "Name": acl_name,
                "Scope": "REGIONAL",
                "DefaultAction": {"Allow": {}},
                "Rules": [{
                    "Name": "nested-logic",
                    "Priority": 0,
                    "Action": {"Block": {}},
                    "Statement": _statement({"Fn::GetAtt": ["Patterns", "Arn"]}),
                    "VisibilityConfig": {"SampledRequestsEnabled": False,
                                         "CloudWatchMetricsEnabled": False,
                                         "MetricName": "nested-logic"},
                }],
                "VisibilityConfig": {"SampledRequestsEnabled": False,
                                     "CloudWatchMetricsEnabled": False,
                                     "MetricName": acl_name},
            }},
        },
        "Outputs": {
            "AclId": {"Value": {"Fn::GetAtt": ["Acl", "Id"]}},
            "AclArn": {"Value": {"Fn::GetAtt": ["Acl", "Arn"]}},
            "SetId": {"Value": {"Fn::GetAtt": ["Patterns", "Id"]}},
            "SetArn": {"Value": {"Fn::GetAtt": ["Patterns", "Arn"]}},
        },
    })


def _as_read(node):
    """``node`` as WAFv2 returns it: every ByteMatch SearchString is a blob (bytes)."""
    if isinstance(node, list):
        return [_as_read(n) for n in node]
    if isinstance(node, dict):
        return {k: (v.encode() if k == "SearchString" else _as_read(v)) for k, v in node.items()}
    return node


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack web ACL rule nesting Or > And > Not > Or > RegexMatch reads back intact from WAFv2.

    The innermost regex keeps its LOWERCASE text transformation and the sibling pattern-set
    reference resolves to the stack's own set; the stack delete removes both.
    """
    cf = ctx.client("cloudformation")
    waf = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-wafnest-")
    acl = ctx.unique_name("sim2real-xsvc-wafnest-acl-")
    pattern_set = ctx.unique_name("sim2real-xsvc-wafnest-re-")

    stack_id = create_stack(ctx, cf, stack, _template(acl, pattern_set))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx, _STACK_WAIT_S))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:wafv2:{ctx.region}:{ctx.account}:regional"
    assert _ID_RE.match(out["SetId"]), f"GetAtt Patterns.Id {out['SetId']!r}"
    assert _ID_RE.match(out["AclId"]), f"GetAtt Acl.Id {out['AclId']!r}"
    set_arn = f"{prefix}/regexpatternset/{pattern_set}/{out['SetId']}"
    acl_arn = f"{prefix}/webacl/{acl}/{out['AclId']}"
    assert (out["SetArn"], out["AclArn"]) == (set_arn, acl_arn), f"GetAtt Arns {out!r}"

    patterns = waf.get_regex_pattern_set(Name=pattern_set, Scope="REGIONAL", Id=out["SetId"])
    regexes = [r["RegexString"] for r in patterns["RegexPatternSet"]["RegularExpressionList"]]
    assert (patterns["RegexPatternSet"]["ARN"], regexes) == (set_arn, _PATTERNS), (
        f"GetRegexPatternSet {patterns['RegexPatternSet']!r}"
    )

    web_acl = waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=out["AclId"])["WebACL"]
    assert web_acl["ARN"] == acl_arn, f"GetWebACL ARN {web_acl['ARN']!r}"
    assert [r["Name"] for r in web_acl["Rules"]] == ["nested-logic"], f"{web_acl['Rules']!r}"
    got = web_acl["Rules"][0]["Statement"]
    want = _as_read(_statement(set_arn))
    assert got == want, f"GetWebACL statement {got!r}, expected {want!r}"
    inner = got["OrStatement"]["Statements"][0]["AndStatement"]["Statements"][0][
        "NotStatement"]["Statement"]["OrStatement"]["Statements"][0]["RegexMatchStatement"]
    assert inner["TextTransformations"] == [{"Priority": 0, "Type": "LOWERCASE"}], (
        f"innermost TextTransformations {inner['TextTransformations']!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: waf.get_web_acl(Name=acl, Scope="REGIONAL", Id=out["AclId"]), *_GONE)
    expect_error(lambda: waf.get_regex_pattern_set(
        Name=pattern_set, Scope="REGIONAL", Id=out["SetId"]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
