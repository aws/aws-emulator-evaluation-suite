"""budget-action-iam-roles-over-100-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "budget-action-iam-roles-over-100-rejected"
GROUP = "validation"
SERVICES = ["budgets"]

# Far above what the account spends, so the 90% ACTUAL threshold is never met and nothing executes.
_LIMIT_USD = "1000000"
_MAX_ROLES = 100
# A just-created execution role reads as unassumable or invalid until IAM propagates it.
_PROPAGATION_CODES = {"AccessDeniedException", "InvalidParameterException"}
_OVER_MESSAGE = (
    "1 validation error detected: Value at 'definition.iamActionDefinition.roles' failed to "
    "satisfy constraint: Member must have length less than or equal to 100"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the create to be refused, but it returned {result!r}")


def _execution_role(ctx, iam) -> str:
    """A role the budgets service may assume to attach and detach role policies."""
    name = ctx.unique_name("sim2real-bud-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "budgets.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
                       "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="attach-detach", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="attach-detach"), "NoSuchEntity"
    ))
    return arn


def _create_when_assumable(create, *, attempts: int = 10):
    """Retries only while the new execution role is still propagating to the budgets service."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            propagating = exc.response["Error"]["Code"] in _PROPAGATION_CODES
            if not propagating or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _actions(budgets, account: str, budget: str) -> dict:
    pages = budgets.get_paginator("describe_budget_actions_for_budget").paginate(
        AccountId=account, BudgetName=budget
    )
    return {a["ActionId"]: a for page in pages for a in page["Actions"]}


def _until(read, ready, what: str, *, budget_s: float = 60.0):
    """Re-reads until ``ready(value)``: a new action may reach the readers after its create."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s}s; last read {value!r}")
        time.sleep(2.0)


def _described(budgets, account: str, budget: str, action_id: str):
    try:
        return budgets.describe_budget_action(
            AccountId=account, BudgetName=budget, ActionId=action_id
        )["Action"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An IAM budget action names at most 100 roles: 100 are stored and read back in full,
    101 are refused with a length validation error and no action is created.
    """
    budgets = ctx.client("budgets")
    iam = ctx.client("iam")
    account = ctx.account
    budget = ctx.unique_name("sim2real-bud-roles-")

    budgets.create_budget(
        AccountId=account,
        Budget={"BudgetName": budget, "BudgetType": "COST", "TimeUnit": "MONTHLY",
                "BudgetLimit": {"Amount": _LIMIT_USD, "Unit": "USD"}},
    )
    ctx.on_cleanup(_teardown(
        lambda: budgets.delete_budget(AccountId=account, BudgetName=budget), "NotFoundException"
    ))

    policy_name = ctx.unique_name("sim2real-bud-deny-")
    document = {"Version": "2012-10-17",
                "Statement": [{"Effect": "Deny", "Action": "budgets:ModifyBudget", "Resource": "*"}]}
    policy_arn = iam.create_policy(
        PolicyName=policy_name, PolicyDocument=json.dumps(document),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_policy(PolicyArn=policy_arn), "NoSuchEntity"))
    exec_arn = _execution_role(ctx, iam)

    stem = ctx.unique_name("sim2real-bud-target-")
    targets = [f"{stem}-{i:03d}" for i in range(_MAX_ROLES + 1)]

    def create(roles):
        return budgets.create_budget_action(
            AccountId=account, BudgetName=budget, NotificationType="ACTUAL",
            ActionType="APPLY_IAM_POLICY",
            ActionThreshold={"ActionThresholdValue": 90.0, "ActionThresholdType": "PERCENTAGE"},
            Definition={"IamActionDefinition": {"PolicyArn": policy_arn, "Roles": roles}},
            ExecutionRoleArn=exec_arn, ApprovalModel="MANUAL",
            Subscribers=[{"SubscriptionType": "EMAIL", "Address": "budget-actions@example.com"}],
        )

    # At the limit: 100 role names are accepted and stored in full.
    action_id = _create_when_assumable(lambda: create(targets[:_MAX_ROLES]))["ActionId"]
    ctx.on_cleanup(_teardown(
        lambda aid=action_id: budgets.delete_budget_action(
            AccountId=account, BudgetName=budget, ActionId=aid),
        "NotFoundException",
    ))
    stored = _until(lambda: _described(budgets, account, budget, action_id),
                    lambda a: a is not None, "the created action")
    stored_roles = stored["Definition"]["IamActionDefinition"]["Roles"]
    assert sorted(stored_roles) == sorted(targets[:_MAX_ROLES]), (
        f"the action stored {len(stored_roles)} roles, expected the {_MAX_ROLES} sent; "
        f"missing {sorted(set(targets[:_MAX_ROLES]) - set(stored_roles))[:3]!r}"
    )
    assert stored["Status"] == "STANDBY", f"a new action's status was {stored['Status']!r}"

    # One over the limit: refused with the length constraint, and no second action appears.
    got = _refusal(lambda: create(targets))
    assert got == ("ValidationException", _OVER_MESSAGE), f"101 roles answered {got!r}"
    _until(lambda: _actions(budgets, account, budget),
           lambda acts: action_id in acts, "the created action in the budget's list")
    # A later independent read of the control, then a fresh listing: a refused action stored
    # behind the response has had the time of both reads to appear.
    control = _described(budgets, account, budget, action_id)
    assert control is not None and control["Status"] == "STANDBY", (
        f"the action created at the limit read back as {control!r} after the refusal"
    )
    listed = _actions(budgets, account, budget)
    assert set(listed) == {action_id}, (
        f"after the refused create the budget lists {len(listed)} action(s), expected only the "
        f"one created at the limit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
