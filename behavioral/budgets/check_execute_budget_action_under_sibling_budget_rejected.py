"""execute-budget-action-under-sibling-budget-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-budget-action-under-sibling-budget-rejected"
GROUP = "overly-permissive"
SERVICES = ["budgets"]

# A limit no sandbox spend approaches, so the action threshold is never crossed and the action
# stays in STANDBY for the whole check.
_LIMIT_USD = "750000.0"


def _swallow_missing(undo, *codes):
    """A cleanup that treats only the named not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _new_budget(budgets, account, name):
    budgets.create_budget(
        AccountId=account,
        Budget={
            "BudgetName": name,
            "BudgetType": "COST",
            "TimeUnit": "MONTHLY",
            "BudgetLimit": {"Amount": _LIMIT_USD, "Unit": "USD"},
        },
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _remove_action_and_wait(budgets, account, budget, action_id):
    """Delete the action, then poll until it is gone, so its execution role outlives it."""
    try:
        budgets.delete_budget_action(AccountId=account, BudgetName=budget, ActionId=action_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    for _ in range(10):
        try:
            budgets.describe_budget_action(AccountId=account, BudgetName=budget, ActionId=action_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the budget action was still readable 20 s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A budget action is addressable only through the budget that owns it: executing it under a
    sibling budget of the same account is NotFoundException, and the action stays STANDBY.
    """
    budgets = ctx.client("budgets")
    iam = ctx.client("iam")
    account = ctx.account

    role = ctx.unique_name("sim2real-bud-sib-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "budgets.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    inline = "attach-detach"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=inline,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"], "Resource": "*"}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _swallow_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName=inline), "NoSuchEntity")
    )

    # The policy the action would attach: the check's own deny-everything policy.
    deny_arn = iam.create_policy(
        PolicyName=ctx.unique_name("sim2real-bud-sib-deny-"),
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_policy(PolicyArn=deny_arn), "NoSuchEntity"))

    owner = ctx.unique_name("sim2real-bud-sib-owner-")
    _new_budget(budgets, account, owner)
    ctx.on_cleanup(
        _swallow_missing(lambda: budgets.delete_budget(AccountId=account, BudgetName=owner), "NotFoundException")
    )
    sibling = ctx.unique_name("sim2real-bud-sib-other-")
    _new_budget(budgets, account, sibling)
    ctx.on_cleanup(
        _swallow_missing(lambda: budgets.delete_budget(AccountId=account, BudgetName=sibling), "NotFoundException")
    )

    # The budgets service principal cannot assume a freshly created role until IAM propagates it,
    # and no read reports when that has happened: retry the create on that one refusal, bounded.
    action_id = None
    for attempt in range(8):
        try:
            action_id = budgets.create_budget_action(
                AccountId=account,
                BudgetName=owner,
                NotificationType="ACTUAL",
                ActionType="APPLY_IAM_POLICY",
                ActionThreshold={"ActionThresholdValue": 90.0, "ActionThresholdType": "PERCENTAGE"},
                Definition={
                    "IamActionDefinition": {"PolicyArn": deny_arn, "Roles": [role]}
                },
                ExecutionRoleArn=role_arn,
                ApprovalModel="MANUAL",
                Subscribers=[{"SubscriptionType": "EMAIL", "Address": "success@simulator.amazonses.com"}],
            )["ActionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    ctx.on_cleanup(lambda aid=action_id: _remove_action_and_wait(budgets, account, owner, aid))
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", action_id), (
        f"CreateBudgetAction returned ActionId {action_id!r}, expected a lowercase hyphenated UUID"
    )

    # Positive control: under its owning budget the action is readable and the execute call reaches
    # it, answering with the action's own state rather than with not-found.
    owned = budgets.describe_budget_action(AccountId=account, BudgetName=owner, ActionId=action_id)["Action"]
    assert owned["BudgetName"] == owner, f"owning budget read back as {owned['BudgetName']!r}, expected {owner!r}"
    assert owned["Status"] == "STANDBY", f"a fresh action is {owned['Status']!r}, expected 'STANDBY'"
    reached = _refusal(
        lambda: budgets.execute_budget_action(
            AccountId=account, BudgetName=owner, ActionId=action_id, ExecutionType="APPROVE_BUDGET_ACTION"
        )
    )
    expected_locked = ("ResourceLockedException", "This method is not allowed during [ActionStatus: Standby]")
    assert reached == expected_locked, f"execute under the owning budget answered {reached!r}, expected {expected_locked!r}"

    # The same call naming the sibling budget does not find the action at all. The not-found
    # message is graded by its fixed prefix and suffix; the identifiers between them are not.
    head, tail = "Action for [AccountId: ", "] is not found!"
    code, message = _refusal(
        lambda: budgets.execute_budget_action(
            AccountId=account, BudgetName=sibling, ActionId=action_id, ExecutionType="APPROVE_BUDGET_ACTION"
        )
    )
    assert code == "NotFoundException", f"execute under the sibling budget answered {code!r}, expected 'NotFoundException'"
    assert message.startswith(head) and message.endswith(tail), (
        f"execute under the sibling budget said {message!r}, expected {head!r}...{tail!r}"
    )
    code, message = _refusal(
        lambda: budgets.describe_budget_action(AccountId=account, BudgetName=sibling, ActionId=action_id)
    )
    assert code == "NotFoundException", f"describe under the sibling budget answered {code!r}, expected 'NotFoundException'"
    assert message.startswith(head) and message.endswith(tail), (
        f"describe under the sibling budget said {message!r}, expected {head!r}...{tail!r}"
    )

    # Independent reads: the sibling owns no action, and the owner's action is unchanged.
    sibling_actions = []
    for page in budgets.get_paginator("describe_budget_actions_for_budget").paginate(
        AccountId=account, BudgetName=sibling
    ):
        sibling_actions.extend(page["Actions"])
    assert sibling_actions == [], f"the sibling budget lists {len(sibling_actions)} action(s), expected none"
    owner_ids = []
    for page in budgets.get_paginator("describe_budget_actions_for_budget").paginate(
        AccountId=account, BudgetName=owner
    ):
        owner_ids.extend((a["ActionId"], a["Status"]) for a in page["Actions"])
    assert owner_ids == [(action_id, "STANDBY")], (
        f"the owning budget lists {len(owner_ids)} action(s) with statuses "
        f"{[s for _, s in owner_ids]!r}, expected its one action in 'STANDBY'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
