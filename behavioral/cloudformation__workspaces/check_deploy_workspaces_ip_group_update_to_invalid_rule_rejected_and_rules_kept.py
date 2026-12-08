"""deploy-workspaces-ip-group-update-to-invalid-rule-rejected-and-rules-kept."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-workspaces-ip-group-update-to-invalid-rule-rejected-and-rules-kept"
GROUP = "deploy"
SERVICES = ["cloudformation", "workspaces"]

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
    "Provided list of User Rules contains one or more invalid entries\n"
    ' Response body: {"__type":"InvalidParameterValuesException"} (Service: WorkSpaces; '
    "Operation: UpdateRulesOfIpGroup; Status Code: 400; "
    "Error Code: InvalidParameterValuesException; Request ID: <id>)",
    "InvalidRequest",
)


def _template(group_name, stack, ip_rule):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::WorkSpaces::WorkspaceIpGroup", "Properties": {
            "GroupName": group_name,
            "UserRules": [{"IpRule": ip_rule, "RuleDesc": "allowed client range"}],
            "Tags": [{"Key": "sim2real", "Value": stack}],
        }}},
    })


def _rule_list(ws, group_id):
    rows = ws.describe_ip_groups(GroupIds=[group_id])["Result"]
    assert len(rows) == 1, f"group {group_id} described as {rows!r}"
    return sorted(r["ipRule"] for r in rows[0].get("userRules", []))


def _update_failed_reason(events, logical_id):
    """The reason on the newest UPDATE_FAILED row of ``logical_id``."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(rows) == 1, f"expected one UPDATE_FAILED row for {logical_id}, got {rows!r}"
    return rows[0]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update giving an IP group a malformed rule fails and rolls back to the prior rules.

    WorkSpaces still holds the original rule on the same group, and an update to a valid rule then
    replaces it in place.
    """
    cf = ctx.client("cloudformation")
    ws = ctx.client("workspaces")
    stack = ctx.unique_name("sim2real-cfnwsipg-upd-")
    group_name = ctx.unique_name("sim2real-wsipg-upd-")

    stack_id = create_stack(ctx, cf, stack, _template(group_name, stack, "198.51.100.0/24"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    group_id = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Group"
    )["StackResourceDetail"]["PhysicalResourceId"].rsplit("/", 1)[-1]
    listed = until(lambda: [g["groupId"] for g in paginate(ws, "describe_ip_groups", "Result")
                            if g.get("groupName") == group_name], lambda ids: len(ids) == 1)
    assert listed == [group_id], f"listed {listed!r}, stack physical id ends {group_id!r}"
    assert _rule_list(ws, group_id) == ["198.51.100.0/24"], "created group rules differ"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, stack, "203.0.113.0/40"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"malformed-rule update ended {status!r}"
    reason = _update_failed_reason(stack_events(cf, stack_id), "Group")
    got = handler_reason(reason, ctx.account, group_name, stack, group_id)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    kept = until(lambda: _rule_list(ws, group_id), lambda r: r == ["198.51.100.0/24"])
    assert kept == ["198.51.100.0/24"], f"after the refused update the group holds {kept!r}"

    # Legal neighbour: the same update with a valid /24 prefix replaces the rule in place.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, stack, "203.0.113.0/24"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"valid-rule update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    now = until(lambda: _rule_list(ws, group_id), lambda r: r == ["203.0.113.0/24"])
    assert now == ["203.0.113.0/24"], f"after the valid update the group holds {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
