"""associate-budget-absent-from-budgets-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-budget-absent-from-budgets-rejected"
GROUP = "budgets"
SERVICES = ["budgets", "servicecatalog"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _visible_budget(budgets, account: str, name: str, timeout_s: float = 60.0) -> None:
    """Wait until AWS Budgets answers DescribeBudget for a budget just created."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            budgets.describe_budget(AccountId=account, BudgetName=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"AWS Budgets did not show the new budget within {timeout_s:.0f}s")
        time.sleep(2)


def _refused(call) -> tuple:
    """``(code, message)`` of the refusal ``call()`` raises; an accepted call fails here."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _names(sc, portfolio_id: str) -> list:
    """Budget names on the portfolio from ListBudgetsForResource, following every page."""
    found, token = [], None
    while True:
        page = sc.list_budgets_for_resource(
            ResourceId=portfolio_id, **({"PageToken": token} if token else {}))
        found.extend(b["BudgetName"] for b in page["Budgets"])
        token = page.get("NextPageToken")
        if not token:
            return found


def _until_equal(read, want, timeout_s: float = 60.0):
    """Poll ``read()`` every 2 s until it returns ``want``; raise with the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"wanted {want!r} within {timeout_s:.0f}s, last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Service Catalog looks the budget up in AWS Budgets: associating a name AWS Budgets does not
    hold is refused and records nothing, and the identical call succeeds once that budget exists.
    """
    budgets = ctx.client("budgets")
    sc = ctx.client("servicecatalog")

    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scnob-pf-"), ProviderName="cost-office",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    assert portfolio_id.startswith("port-"), f"portfolio id {portfolio_id!r} lacks port-"

    # Positive control: a budget AWS Budgets holds attaches to a twin portfolio.
    control_budget = ctx.unique_name("sim2real-xsvc-scnob-ok-")
    budgets.create_budget(AccountId=ctx.account, Budget={
        "BudgetName": control_budget, "BudgetType": "COST", "TimeUnit": "MONTHLY",
        "BudgetLimit": {"Amount": "15", "Unit": "USD"},
    }, ResourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: budgets.delete_budget(AccountId=ctx.account, BudgetName=control_budget),
        "NotFoundException"))
    _visible_budget(budgets, ctx.account, control_budget)
    twin_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scnob-twin-"), ProviderName="cost-office",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=twin_id),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_budget_from_resource(BudgetName=control_budget, ResourceId=twin_id),
        "ResourceNotFoundException"))
    sc.associate_budget_with_resource(BudgetName=control_budget, ResourceId=twin_id)
    _until_equal(lambda: _names(sc, twin_id), [control_budget])

    # The one break: a budget name nothing in AWS Budgets carries yet.
    pending = ctx.unique_name("sim2real-xsvc-scnob-late-")
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_budget_from_resource(BudgetName=pending, ResourceId=portfolio_id),
        "ResourceNotFoundException"))
    got = _refused(lambda: sc.associate_budget_with_resource(
        BudgetName=pending, ResourceId=portfolio_id))
    want = ("ResourceNotFoundException",
            f"Unable to get budget: {pending} - the budget doesn't exist.")
    assert got == want, f"associating an absent budget answered {got!r}, expected {want!r}"
    empty = _names(sc, portfolio_id)
    assert empty == [], f"the refused association left the portfolio listing {empty!r}"
    described = sc.describe_portfolio(Id=portfolio_id).get("Budgets", [])
    assert described == [], f"DescribePortfolio reports budgets {described!r} after the refusal"

    # Restore: once AWS Budgets holds that name, the identical call goes through.
    budgets.create_budget(AccountId=ctx.account, Budget={
        "BudgetName": pending, "BudgetType": "COST", "TimeUnit": "MONTHLY",
        "BudgetLimit": {"Amount": "15", "Unit": "USD"},
    }, ResourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: budgets.delete_budget(AccountId=ctx.account, BudgetName=pending),
        "NotFoundException"))
    _visible_budget(budgets, ctx.account, pending)
    sc.associate_budget_with_resource(BudgetName=pending, ResourceId=portfolio_id)
    _until_equal(lambda: _names(sc, portfolio_id), [pending])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
