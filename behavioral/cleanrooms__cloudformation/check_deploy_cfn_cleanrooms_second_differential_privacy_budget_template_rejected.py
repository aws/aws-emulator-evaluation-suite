"""deploy-cfn-cleanrooms-second-differential-privacy-budget-template-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-cleanrooms-second-differential-privacy-budget-template-rejected"
GROUP = "deploy"
SERVICES = ["cleanrooms", "cloudformation"]

# CloudFormation helpers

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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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
    """CreateStack tagged sim2real=<name>; its delete is registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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

_MISSING = "ResourceNotFoundException"


def _open_collaboration(ctx, cr, label):
    """A one-member collaboration plus the caller's membership, torn down collaboration-first."""
    name = ctx.unique_name(f"sim2real-crcfn-{label}-")
    collab = cr.create_collaboration(
        name=name, description="target of a CloudFormation deploy", members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags={"sim2real": name},
    )["collaboration"]
    member_ids = []
    ctx.on_cleanup(lambda cid=collab["id"]: _close_collaboration(cr, cid, member_ids))
    membership = cr.create_membership(
        collaborationIdentifier=collab["id"], queryLogStatus="DISABLED", tags={"sim2real": name},
    )["membership"]
    member_ids.append(membership["id"])
    return collab, membership


def _close_collaboration(cr, collab_id, member_ids):
    """The creator's active membership is refused a delete, so the collaboration goes first."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    for member_id in member_ids:
        deadline = time.monotonic() + 90
        status = None
        while status != "COLLABORATION_DELETED":
            status = cr.get_membership(membershipIdentifier=member_id)["membership"]["status"]
            if status != "COLLABORATION_DELETED":
                if time.monotonic() > deadline:
                    raise AssertionError(f"membership {member_id} still {status!r}")
                time.sleep(2)
        try:
            cr.delete_membership(membershipIdentifier=member_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise


def _template(membership_id, epsilon, noise, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Budget": {"Type": "AWS::CleanRooms::PrivacyBudgetTemplate", "Properties": {
            "MembershipIdentifier": membership_id,
            "AutoRefresh": "NONE",
            "PrivacyBudgetType": "DIFFERENTIAL_PRIVACY",
            "Parameters": {"Epsilon": epsilon, "UsersNoisePerQuery": noise},
            "Tags": [{"Key": "sim2real-budget", "Value": label}],
        }}},
        "Outputs": {
            "BudgetRef": {"Value": {"Ref": "Budget"}},
            "BudgetArn": {"Value": {"Fn::GetAtt": ["Budget", "Arn"]}},
            "BudgetId": {"Value": {"Fn::GetAtt": ["Budget", "PrivacyBudgetTemplateIdentifier"]}},
            "CollabId": {"Value": {"Fn::GetAtt": ["Budget", "CollaborationIdentifier"]}},
            "CollabArn": {"Value": {"Fn::GetAtt": ["Budget", "CollaborationArn"]}},
            "MemberArn": {"Value": {"Fn::GetAtt": ["Budget", "MembershipArn"]}},
        },
    })


_LOST = ("A Privacy Budget Template for Differential Privacy already exists in collaboration {}. "
         "(Service: CleanRooms, Status Code: 409, Request ID: <id>) (SDK Attempt Count: <n>)",
         "AlreadyExists")


def _templates_of(cr, member_id):
    return paginate(cr, "list_privacy_budget_templates", "privacyBudgetTemplateSummaries",
                    membershipIdentifier=member_id)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CloudFormation differential-privacy budget template in one membership is refused.

    The handler reports the existing template, the first keeps its epsilon and no second one
    lists, while the same template deploys into a membership that holds none.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    collab, membership = _open_collaboration(ctx, cr, "pbtdup")
    member_id = membership["id"]
    _, spare = _open_collaboration(ctx, cr, "pbtfree")
    label = ctx.unique_name("budget-")

    first_id = create_stack(ctx, cf, ctx.unique_name("sim2real-crcfn-pbtdup-first-"),
                            _template(member_id, 4, 25, label))
    status = wait_stack(cf, first_id)
    assert status == "CREATE_COMPLETE", f"first budget stack ended {status!r}"
    first = until(ctx, lambda: _templates_of(cr, member_id), bool)
    assert len(first) == 1, f"ListPrivacyBudgetTemplates after the first stack {first!r}"

    # Control: the identical second template, aimed at a membership with no template yet.
    twin_id = create_stack(ctx, cf, ctx.unique_name("sim2real-crcfn-pbtdup-twin-"),
                           _template(spare["id"], 9, 50, label))
    status = wait_stack(cf, twin_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    twin = until(ctx, lambda: _templates_of(cr, spare["id"]), bool)
    twin_params = cr.get_privacy_budget_template(
        membershipIdentifier=spare["id"], privacyBudgetTemplateIdentifier=twin[0]["id"]
    )["privacyBudgetTemplate"]["parameters"]
    assert twin_params == {"differentialPrivacy": {"epsilon": 9, "usersNoisePerQuery": 50}}, (
        f"control template parameters {twin_params!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-crcfn-pbtdup-second-"),
                          _template(member_id, 9, 50, label))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"duplicate budget stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Budget"), ctx.account)
    want = (_LOST[0].format(collab["id"]), _LOST[1])
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # Effect absent: still exactly the first template, with its own parameters.
    kept = _templates_of(cr, member_id)
    assert [t["id"] for t in kept] == [first[0]["id"]], f"templates after the refusal {kept!r}"
    kept_params = cr.get_privacy_budget_template(
        membershipIdentifier=member_id, privacyBudgetTemplateIdentifier=first[0]["id"]
    )["privacyBudgetTemplate"]["parameters"]
    assert kept_params == {"differentialPrivacy": {"epsilon": 4, "usersNoisePerQuery": 25}}, (
        f"the first template after the refusal {kept_params!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
