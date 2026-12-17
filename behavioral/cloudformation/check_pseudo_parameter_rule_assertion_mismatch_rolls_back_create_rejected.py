"""pseudo-parameter-rule-assertion-mismatch-rolls-back-create-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pseudo-parameter-rule-assertion-mismatch-rolls-back-create-rejected"
GROUP = "template_rules"
SERVICES = ["cloudformation"]

_ACCOUNT_RULE = "Stack must be created in another account"
_REGION_RULE = "Stack must be created in another Region"
_STACK_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[A-Za-z0-9-]+/[0-9a-f-]{36}$"
)
_CHANGE_SET_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:changeSet/[A-Za-z0-9-]+/[0-9a-f-]{36}$"
)
_STACK_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(account_value: str, region_value: str) -> str:
    """One wait-condition handle behind two rules comparing the account and Region pseudo parameters."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Rules": {
            "AccountGuard": {"Assertions": [{
                "Assert": {"Fn::Equals": [{"Ref": "AWS::AccountId"}, account_value]},
                "AssertDescription": _ACCOUNT_RULE,
            }]},
            "RegionGuard": {"Assertions": [{
                "Assert": {"Fn::Equals": [{"Ref": "AWS::Region"}, region_value]},
                "AssertDescription": _REGION_RULE,
            }]},
        },
        "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    })


def _budget(ctx, share: float) -> float:
    return max(60.0, (ctx.time_left() or 900.0) * share)


def _wait_stack(cf, stack_id: str, budget_s: float) -> dict:
    """Poll DescribeStacks until the stack reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if status in _STACK_DONE:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack stayed at {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _wait_change_set(cf, change_set_id: str, budget_s: float) -> dict:
    """Poll DescribeChangeSet until it leaves its pending and in-progress states."""
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set stayed at {cs['Status']!r} for {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cf, stack_id: str, budget_s: float) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; a stack id never goes not-found."""
    cf.delete_stack(StackName=stack_id)
    final = _wait_stack(cf, stack_id, budget_s)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended at {final['StackStatus']!r}")


def _rollback_reasons(cf, stack_id: str, stack_name: str) -> list:
    """The stack-level ROLLBACK_IN_PROGRESS reasons from DescribeStackEvents."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [
        e.get("ResourceStatusReason", "")
        for page in pages for e in page["StackEvents"]
        if e["LogicalResourceId"] == stack_name and e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"
    ]


def _assert_refused_by_rule(cf, stack: dict, stack_name: str, description: str) -> None:
    """The stack rolled back with nothing provisioned and a stack event naming the failed assertion."""
    assert stack["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a false rule assertion must roll the create back; got {stack['StackStatus']!r}"
    )
    resources = cf.describe_stack_resources(StackName=stack["StackId"])["StackResources"]
    assert resources == [], f"a false rule assertion must provision nothing; got {resources!r}"
    pattern = re.compile(
        rf"^Parameter validation failed: assertion error: {re.escape(description)}\b.*$"
    )
    reasons = _rollback_reasons(cf, stack["StackId"], stack_name)
    assert any(pattern.match(r) for r in reasons), (
        f"no ROLLBACK_IN_PROGRESS event names the assertion {description!r}; reasons were {reasons!r}"
    )


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule asserting AWS::AccountId or AWS::Region equals another value rolls a CreateStack or an
    executed CREATE change set back with no resource and the AssertDescription as the reason; the
    same rules comparing to the caller's own account and Region create the stack.
    """
    cf = ctx.client("cloudformation")
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account has shape {len(account)} chars"
    # Region names here are only a comparison operand in the rule; nothing is created or called there.
    other_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    def create(prefix: str, body: str) -> tuple:
        name = ctx.unique_name(prefix)
        stack_id = cf.create_stack(StackName=name, TemplateBody=body, Tags=tags_)["StackId"]
        assert _STACK_ID.match(stack_id), f"CreateStack returned a StackId of unexpected shape: {stack_id!r}"
        ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cf, sid, _budget(ctx, 0.2)))
        return name, stack_id

    wrong_account = create("sim2real-behav-pseudo-acct-", _template("not-this-account", ctx.region))
    wrong_region = create("sim2real-behav-pseudo-rgn-", _template(account, other_region))
    control = create("sim2real-behav-pseudo-ok-", _template(account, ctx.region))

    # A CREATE change set over the account mismatch: the change set and its execution.
    cs_stack = ctx.unique_name("sim2real-behav-pseudo-cs-")
    made = cf.create_change_set(
        StackName=cs_stack, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="CREATE",
        TemplateBody=_template("not-this-account", ctx.region), Tags=tags_,
    )
    assert _STACK_ID.match(made["StackId"]), f"CreateChangeSet StackId shape: {made['StackId']!r}"
    ctx.on_cleanup(lambda sid=made["StackId"]: _delete_stack(cf, sid, _budget(ctx, 0.2)))
    assert _CHANGE_SET_ID.match(made["Id"]), f"CreateChangeSet Id shape: {made['Id']!r}"

    change_set = _wait_change_set(cf, made["Id"], _budget(ctx, 0.3))
    assert (change_set["Status"], change_set["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the change set over a false rule ended at {change_set['Status']!r}/"
        f"{change_set['ExecutionStatus']!r}: {change_set.get('StatusReason')!r}"
    )
    planned = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"])
               for c in change_set["Changes"]]
    assert planned == [("Add", "Handle")], f"the change set plans {planned!r}, expected one Add of Handle"
    cf.execute_change_set(ChangeSetName=made["Id"])

    for name, stack_id in [wrong_account, wrong_region]:
        final = _wait_stack(cf, stack_id, _budget(ctx, 0.4))
        _assert_refused_by_rule(
            cf, final, name, _ACCOUNT_RULE if stack_id == wrong_account[1] else _REGION_RULE
        )

    executed = _wait_stack(cf, made["StackId"], _budget(ctx, 0.4))
    _assert_refused_by_rule(cf, executed, cs_stack, _ACCOUNT_RULE)

    ok = _wait_stack(cf, control[1], _budget(ctx, 0.4))
    assert ok["StackStatus"] == "CREATE_COMPLETE", (
        f"rules that hold for the caller's account and Region must create; got {ok['StackStatus']!r}"
    )
    built = cf.describe_stack_resources(StackName=control[1])["StackResources"]
    got = [(r["LogicalResourceId"], r["ResourceType"], r["ResourceStatus"]) for r in built]
    assert got == [("Handle", "AWS::CloudFormation::WaitConditionHandle", "CREATE_COMPLETE")], (
        f"the control stack holds {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
