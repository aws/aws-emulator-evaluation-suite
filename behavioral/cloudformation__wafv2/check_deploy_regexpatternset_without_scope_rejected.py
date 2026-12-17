"""deploy-regexpatternset-without-scope-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-regexpatternset-without-scope-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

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



# ---- Check-specific: the template, then run(). ----

_REGEX = "^/internal/[0-9]+$"


def _pattern_template(set_name, scope):
    """One RegexPatternSet; ``scope`` None leaves the required Scope property out."""
    props = {"Name": set_name, "RegularExpressionList": [_REGEX]}
    if scope is not None:
        props["Scope"] = scope
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Patterns": {"Type": "AWS::WAFv2::RegexPatternSet", "Properties": props}},
        "Outputs": {"PatternsId": {"Value": {"Fn::GetAtt": ["Patterns", "Id"]}}},
    })


def _regional_sets(wafv2, name):
    """Ids of REGIONAL regex pattern sets called ``name``, every page read."""
    ids, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_regex_pattern_sets(**kw)
        ids += [s["Id"] for s in page.get("RegexPatternSets", []) if s["Name"] == name]
        if not page.get("NextMarker") or not page.get("RegexPatternSets"):
            return ids
        kw["NextMarker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation RegexPatternSet without Scope fails to create and rolls back, leaving no set.

    The same template with Scope REGIONAL deploys a pattern set WAFv2 reads back.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-regexpatternset.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    good_name = ctx.unique_name("sim2real-xsvc-rxscope-ok-")
    bad_name = ctx.unique_name("sim2real-xsvc-rxscope-no-")

    # Control: the identical template with the one property present.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-rxscope-okstack-"),
                           _pattern_template(good_name, "REGIONAL"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = _regional_sets(wafv2, good_name)
    assert len(listed) == 1, f"ListRegexPatternSets holds {len(listed)} sets for the control name"
    got = wafv2.get_regex_pattern_set(Name=good_name, Scope="REGIONAL", Id=listed[0])
    got = got["RegexPatternSet"]
    got = (got["Name"], [r["RegexString"] for r in got["RegularExpressionList"]],
           got["ARN"].split(":")[5].split("/")[:2])
    assert got == (good_name, [_REGEX], ["regional", "regexpatternset"]), (
        f"control pattern set reads {got!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-rxscope-nostack-"),
                          _pattern_template(bad_name, None))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"scope-less stack ended {status!r}"
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Patterns")
    assert rows == [("Patterns", "CREATE_FAILED"), ("Patterns", "DELETE_COMPLETE")], (
        f"Patterns rows {rows!r}"
    )
    early = validation_rows(cf, bad_id)
    assert early == [], f"refused by early validation, not by the handler: {early!r}"
    failed = [e.get("ResourceStatusReason") for e in events
              if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Patterns", "CREATE_FAILED")]
    msg, code = handler_reason(failed[0], ctx.account, bad_name)
    assert code == "NotFound", f"HandlerErrorCode {code!r}"
    # The tag list between head and tail carries stack values the template does not set.
    head = ("Critical information is missing in your request: CreateRegexPatternSetRequest("
            "name=<name>, scope=null, description=null, regularExpressionList=[Regex("
            f"regexString={_REGEX})], tags=[")
    tail = "]). (Service: Wafv2, Status Code: 403, Request ID: <id>) (SDK Attempt Count: <n>)"
    assert msg.startswith(head) and msg.endswith(tail), f"handler message {msg!r}"

    # Nothing was created under the name the refused set would have had.
    leaked = _regional_sets(wafv2, bad_name)
    assert leaked == [], f"{len(leaked)} pattern set(s) exist for the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
