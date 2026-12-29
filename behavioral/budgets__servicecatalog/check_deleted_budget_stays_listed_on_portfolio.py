"""deleted-budget-stays-listed-on-portfolio."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-budget-stays-listed-on-portfolio"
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


def _listed(sc, portfolio_id: str) -> list:
    """The budget names ListBudgetsForResource reports for the portfolio, every page read."""
    names, token = [], None
    while True:
        page = sc.list_budgets_for_resource(
            ResourceId=portfolio_id, **({"PageToken": token} if token else {}))
        names.extend(b["BudgetName"] for b in page["Budgets"])
        token = page.get("NextPageToken")
        if not token:
            return names


def _wait_for(read, want, timeout_s: float = 60.0):
    """Read every 2 s until ``read()`` equals ``want``; raise quoting the last read."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"wanted {want!r} within {timeout_s:.0f}s, last read {got!r}")
        time.sleep(2)


def _budget_lookup(budgets, account: str, name: str):
    """``("found", limit amount)`` or ``(code, message)`` of DescribeBudget's refusal."""
    try:
        budget = budgets.describe_budget(AccountId=account, BudgetName=name)["Budget"]
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    return "found", budget["BudgetLimit"]["Amount"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a budget in AWS Budgets leaves its Service Catalog association in place: the
    portfolio still lists the deleted budget by name until the association is removed.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/catalogs_budgets.html
    """
    budgets = ctx.client("budgets")
    sc = ctx.client("servicecatalog")

    name = ctx.unique_name("sim2real-xsvc-scgone-")
    budgets.create_budget(AccountId=ctx.account, Budget={
        "BudgetName": name, "BudgetType": "COST", "TimeUnit": "MONTHLY",
        "BudgetLimit": {"Amount": "35", "Unit": "USD"},
    }, ResourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: budgets.delete_budget(AccountId=ctx.account, BudgetName=name),
        "NotFoundException"))

    _visible_budget(budgets, ctx.account, name)
    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scgone-pf-"), ProviderName="finance-team",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    assert portfolio_id.startswith("port-"), f"portfolio id {portfolio_id!r} lacks port-"

    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_budget_from_resource(BudgetName=name, ResourceId=portfolio_id),
        "ResourceNotFoundException"))
    sc.associate_budget_with_resource(BudgetName=name, ResourceId=portfolio_id)
    _wait_for(lambda: _listed(sc, portfolio_id), [name])
    found = _budget_lookup(budgets, ctx.account, name)
    assert found[0] == "found" and float(found[1]) == 35.0, (
        f"DescribeBudget of the live budget answered {found!r}, expected its 35 USD limit"
    )

    budgets.delete_budget(AccountId=ctx.account, BudgetName=name)
    _wait_for(lambda: _budget_lookup(budgets, ctx.account, name)[0], "NotFoundException")
    gone = _budget_lookup(budgets, ctx.account, name)
    want = ("NotFoundException", f"Unable to get budget: {name} - the budget doesn't exist.")
    assert gone == want, f"DescribeBudget after delete answered {gone!r}, expected {want!r}"

    # The association outlives the budget, on every read.
    for attempt in range(3):
        still = _listed(sc, portfolio_id)
        assert still == [name], (
            f"read {attempt + 1} after the budget was deleted lists {still!r}, expected [{name!r}]"
        )
    described = sc.describe_portfolio(Id=portfolio_id)["Budgets"]
    assert described == [{"BudgetName": name}], (
        f"DescribePortfolio after the budget was deleted reports {described!r}"
    )

    # The dangling association is still removable, and its removal empties the list.
    sc.disassociate_budget_from_resource(BudgetName=name, ResourceId=portfolio_id)
    _wait_for(lambda: _listed(sc, portfolio_id), [])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
