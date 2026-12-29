"""deploy-webacl-name-change-replaces-webacl."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-name-change-replaces-webacl"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

# ---- CloudFormation helpers. ----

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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

_GONE = ("WAFNonexistentItemException",
         "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")


def _acl_template(acl_name, metric):
    """One REGIONAL web ACL that counts requests whose query string is longer than 512 bytes."""
    visibility = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                  "MetricName": metric}
    rule = {
        "Name": "count-long-query",
        "Priority": 3,
        "Action": {"Count": {}},
        "Statement": {"SizeConstraintStatement": {
            "FieldToMatch": {"QueryString": {}},
            "ComparisonOperator": "GT",
            "Size": 512,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": dict(visibility, MetricName=f"{metric}-rule"),
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
            "Name": acl_name,
            "Scope": "REGIONAL",
            "Description": "renamed by template edit",
            "DefaultAction": {"Allow": {}},
            "Rules": [rule],
            "VisibilityConfig": visibility,
            "Tags": [{"Key": "acl-purpose", "Value": "rename"}],
        }}},
        "Outputs": {
            "AclRef": {"Value": {"Ref": "Acl"}},
            "AclArn": {"Value": {"Fn::GetAtt": ["Acl", "Arn"]}},
            "AclId": {"Value": {"Fn::GetAtt": ["Acl", "Id"]}},
        },
    })


def _regional_acls_named(wafv2, deadline, *names):
    """ListWebACLs summaries (REGIONAL, every page) whose Name is one of ``names``."""
    found, marker = [], None
    while True:
        page = wafv2.list_web_acls(Scope="REGIONAL", Limit=100,
                                   **({"NextMarker": marker} if marker else {}))
        found += [(s["Name"], s["Id"], s["ARN"]) for s in page.get("WebACLs", [])
                  if s["Name"] in names]
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            return sorted(found)
        if time.monotonic() > deadline:
            raise AssertionError("ListWebACLs still paging at the check's deadline")


def _acl_shape(acl):
    """The templated parts of a GetWebACL WebACL."""
    return (acl["Description"], acl["DefaultAction"],
            [(r["Name"], r["Priority"], r["Action"]) for r in acl["Rules"]])


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Editing a CloudFormation WebACL's create-only Name replaces the web ACL in WAFv2.

    The new name gets a new Id and ARN with the same rules and tags; the old ACL stops existing.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-webacl.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-aclrename-")
    first = ctx.unique_name("sim2real-xsvc-aclrename-a-")
    second = ctx.unique_name("sim2real-xsvc-aclrename-b-")
    metric = ctx.unique_name("aclrename")
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(60.0, left - 120.0))

    stack_id = create_stack(ctx, cf, stack, _acl_template(first, metric))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    listed = until(lambda: _regional_acls_named(wafv2, deadline, first, second), bool)
    assert listed == [(first, before["AclId"], before["AclArn"])], (
        f"ListWebACLs holds {listed!r} for GetAtt Id/Arn {before['AclId']!r}/{before['AclArn']!r}"
    )
    assert before["AclRef"] == f"{first}|{before['AclId']}|REGIONAL", (
        f"Ref {before['AclRef']!r} is not name|id|scope of the listed ACL"
    )
    old = wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=before["AclId"])["WebACL"]
    want_shape = ("renamed by template edit", {"Allow": {}},
                  [("count-long-query", 3, {"Count": {}})])
    assert _acl_shape(old) == want_shape, f"first ACL reads {_acl_shape(old)!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_acl_template(second, metric))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Acl')!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert after["AclId"] != before["AclId"], f"rename kept the Id {after['AclId']!r}"
    assert after["AclArn"] == before["AclArn"].replace(
        f"/webacl/{first}/{before['AclId']}", f"/webacl/{second}/{after['AclId']}"
    ), f"renamed ARN {after['AclArn']!r} from {before['AclArn']!r}"
    rows = decisive_rows(stack_events(cf, stack_id), "Acl")
    assert is_subsequence([("Acl", "CREATE_COMPLETE"), ("Acl", "UPDATE_COMPLETE"),
                           ("Acl", "DELETE_COMPLETE")], rows), f"Acl events {rows!r}"

    # The replaced ACL is deleted during the update's cleanup phase.
    until_raises(lambda: wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=before["AclId"]))
    expect_error(lambda: wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=before["AclId"]),
                 *_GONE)
    want_listed = [(second, after["AclId"], after["AclArn"])]
    listed = until(lambda: _regional_acls_named(wafv2, deadline, first, second),
                   lambda got: got == want_listed)
    assert listed == want_listed, f"after the rename ListWebACLs holds {listed!r}"

    new = wafv2.get_web_acl(Name=second, Scope="REGIONAL", Id=after["AclId"])["WebACL"]
    assert _acl_shape(new) == want_shape, f"replacement ACL reads {_acl_shape(new)!r}"
    acl_tags = wafv2.list_tags_for_resource(ResourceARN=after["AclArn"])
    pairs = {t["Key"]: t["Value"]
             for t in acl_tags["TagInfoForResource"].get("TagList", [])}
    assert pairs.get("acl-purpose") == "rename" and pairs.get("sim2real") == stack, (
        f"replacement ACL tags {pairs!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: wafv2.get_web_acl(Name=second, Scope="REGIONAL", Id=after["AclId"]))
    expect_error(lambda: wafv2.get_web_acl(Name=second, Scope="REGIONAL", Id=after["AclId"]),
                 *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
