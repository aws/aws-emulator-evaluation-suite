"""deploy-custom-detection-rule-association-dry-run-reads-back-and-stack-delete-removes-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-detection-rule-association-dry-run-reads-back-and-stack-delete-removes-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "guardduty"]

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


# ---- Check-specific: the template, then run(). ----


def _all_pages(call, key, **kw):
    """Every item under ``key``, following NextToken (these list calls have no SDK paginator)."""
    items = []
    while True:
        page = call(**kw)
        items += page[key]
        if not page.get("NextToken"):
            return items
        kw["NextToken"] = page["NextToken"]


_GONE = ("ResourceNotFoundException", "Association not found: <id>")


def _free_rule(gd, skip=()):
    """The first AWS-published detection rule, by id, with no association and not in ``skip``."""
    detectors = paginate(gd, "list_detectors", "DetectorIds")
    assert len(detectors) == 1, f"expected one GuardDuty detector, found {len(detectors)}"
    rules = sorted(r["RuleId"] for r in _all_pages(gd.list_custom_detection_rules, "Rules"))
    used = {a["RuleId"] for a in _all_pages(gd.list_custom_detection_rule_associations,
                                            "RuleAssociations")}
    free = [r for r in rules if r not in used and r not in skip]
    assert free, f"all {len(rules)} published detection rules are already associated"
    return free[0]


def _rule_listing(gd, rule_id):
    """A reader of the account's associations for ``rule_id``."""
    return lambda: [a for a in _all_pages(gd.list_custom_detection_rule_associations,
                                          "RuleAssociations") if a["RuleId"] == rule_id]


def _deploy(ctx, cf, gd, attempts=3):
    """Deploy the association on a free rule; return ``(rule_id, stack, stack_id)``.

    A rule another caller associates between the listing and the deploy fails only that stack:
    it is deleted and the next free rule is tried. Any other failed deploy raises.
    """
    taken = set()
    for _ in range(attempts):
        rule_id = _free_rule(gd, taken)
        stack = ctx.unique_name("sim2real-cfngd-rule-")
        stack_id = create_stack(ctx, cf, stack, _template(rule_id, "first"))
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return rule_id, stack, stack_id
        rows = decisive_rows(stack_events(cf, stack_id))
        if not _rule_listing(gd, rule_id)():
            raise AssertionError(f"stack ended {status!r}: {rows!r}")
        delete_stack(cf, stack_id)
        taken.add(rule_id)
    raise AssertionError(f"another caller associated each of {attempts} free rules first")


def _expect_gone(fn):
    """Assert ``fn()`` raises the association not-found error; its trailing id is masked."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), re.sub(r"[A-Za-z0-9_-]{1,64}$", "<id>", err.get("Message") or ""))
        assert got == _GONE, f"expected {_GONE!r}, got {got!r}"
        return
    raise AssertionError(f"expected {_GONE[0]} but the call succeeded: {result!r}")


def _tags(stack, stack_id, label):
    """The template tag, the stack tag and the aws:cloudformation tags the stack adds."""
    return {"sim2real-assoc": label, "sim2real": stack, "aws:cloudformation:stack-name": stack,
            "aws:cloudformation:stack-id": stack_id, "aws:cloudformation:logical-id": "Assoc"}


def _template(rule_id, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Assoc": {"Type": "AWS::GuardDuty::CustomDetectionRuleAssociation",
                                "Properties": {
                                    "RuleId": rule_id,
                                    "Mode": "DRY_RUN",
                                    "Tags": [{"Key": "sim2real-assoc", "Value": label}],
                                }}},
        "Outputs": {
            "AssocRef": {"Value": {"Ref": "Assoc"}},
            "AssocId": {"Value": {"Fn::GetAtt": ["Assoc", "AssociationId"]}},
            "AssocArn": {"Value": {"Fn::GetAtt": ["Assoc", "Arn"]}},
            "AssocAccount": {"Value": {"Fn::GetAtt": ["Assoc", "AccountId"]}},
        },
    })


# No in-place update is graded: the type's update handler answers a Tags change with a
# GuardDuty 403 (GeneralServiceException) and its rollback fails the same way.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A stacked DRY_RUN detection rule association reads back through GuardDuty by its id and ARN.

    Its Ref, Arn and AccountId match GuardDuty's read, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    rule_id, stack, stack_id = _deploy(ctx, cf, gd)
    out = stack_outputs(cf, stack_id)
    aid = out["AssocId"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", aid), (
        f"GetAtt AssociationId does not match the modeled id pattern ({len(aid)} chars)"
    )
    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:guardduty:{ctx.region}:{ctx.account}:detection-rule/custom/"
           f"{rule_id}/association/{aid}")
    # The primary identifier is the pair (RuleId, AssociationId), and Ref joins it with "|".
    got_ids = (out["AssocRef"], out["AssocArn"], out["AssocAccount"])
    assert got_ids == (f"{rule_id}|{aid}", arn, ctx.account), (
        f"Ref, GetAtt Arn and AccountId are {got_ids!r}"
    )

    listed = until(_rule_listing(gd, rule_id),
                   lambda rows: aid in [r["AssociationId"] for r in rows])
    mine = [r for r in listed if r["AssociationId"] == aid]
    assert len(mine) == 1, f"ListCustomDetectionRuleAssociations holds it {len(mine)}x"
    assert (mine[0]["Arn"], mine[0]["Mode"]) == (arn, "DRY_RUN"), f"listed as {mine[0]!r}"
    read = lambda: gd.get_custom_detection_rule_association(RuleId=rule_id, AssociationId=aid)  # noqa: E731
    got = read()
    detail = got["RuleAssociation"]
    view = {k: detail.get(k) for k in ("AssociationId", "Arn", "RuleId", "AccountId", "Mode")}
    want = {"AssociationId": aid, "Arn": arn, "RuleId": rule_id, "AccountId": ctx.account,
            "Mode": "DRY_RUN"}
    assert view == want, f"GetCustomDetectionRuleAssociation reads {view!r}, expected {want!r}"
    # A dry-run association carries an expiry after its creation time.
    assert detail["ExpiresAt"] > detail["CreatedAt"], (
        f"ExpiresAt {detail.get('ExpiresAt')!r} is not after CreatedAt {detail['CreatedAt']!r}"
    )
    assert got.get("Tags") == _tags(stack, stack_id, "first"), f"tagged {got.get('Tags')!r}"

    delete_stack(cf, stack_id)
    until_raises(read)
    _expect_gone(read)
    _expect_gone(lambda: gd.update_custom_detection_rule_association(
        RuleId=rule_id, AssociationId=aid, Mode="DRY_RUN"))
    left = until(_rule_listing(gd, rule_id),
                 lambda rows: aid not in [r["AssociationId"] for r in rows])
    assert aid not in [r["AssociationId"] for r in left], "the deleted association is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
