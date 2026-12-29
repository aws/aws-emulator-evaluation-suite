"""deleted-budget-association-on-product-carries-only-its-name."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-budget-association-on-product-carries-only-its-name"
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


_BLUEPRINT = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Description": "placeholder version so the product can exist",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _template_url(ctx, s3) -> str:
    """Put the product template in a bucket of this check's own and return its object URL."""
    bucket = ctx.unique_name("sim2real-xsvc-scb-tpl-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="blueprint.json", Body=_BLUEPRINT.encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="blueprint.json"),
                             "NoSuchBucket"))
    return ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/blueprint.json", bucket, "blueprint.json")


def _product_budgets(sc, product_id: str) -> list:
    """The Budgets member of DescribeProductAsAdmin for the product, as returned."""
    return sc.describe_product_as_admin(Id=product_id).get("Budgets", [])


def _poll(read, done, timeout_s: float = 60.0):
    """Call ``read()`` every 2 s until ``done(value)``; raise quoting the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"not reached within {timeout_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _describe_budget(budgets, account: str, name: str):
    """The budget's limit amount, or the ``(code, message)`` DescribeBudget is refused with."""
    try:
        return budgets.describe_budget(AccountId=account, BudgetName=name)["Budget"]["BudgetLimit"]
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A product's budget association survives the budget's deletion in AWS Budgets and carries
    only the budget's name, while AWS Budgets itself no longer answers for that budget.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/catalogs_budgets.html
    """
    budgets = ctx.client("budgets")
    sc = ctx.client("servicecatalog")

    budget = ctx.unique_name("sim2real-xsvc-scorph-")
    budgets.create_budget(AccountId=ctx.account, Budget={
        "BudgetName": budget, "BudgetType": "COST", "TimeUnit": "QUARTERLY",
        "BudgetLimit": {"Amount": "60", "Unit": "USD"},
    }, ResourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: budgets.delete_budget(AccountId=ctx.account, BudgetName=budget),
        "NotFoundException"))

    _visible_budget(budgets, ctx.account, budget)
    url = _template_url(ctx, ctx.client("s3"))
    product_id = sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scorph-prod-"), Owner="platform-team",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product_id),
                             "ResourceNotFoundException"))
    assert product_id.startswith("prod-"), f"product id {product_id!r} lacks prod-"

    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_budget_from_resource(BudgetName=budget, ResourceId=product_id),
        "ResourceNotFoundException"))
    sc.associate_budget_with_resource(BudgetName=budget, ResourceId=product_id)
    live = _poll(lambda: _product_budgets(sc, product_id), lambda v: v != [])
    assert live == [{"BudgetName": budget}], f"the product reports budgets {live!r}"
    limit = _describe_budget(budgets, ctx.account, budget)
    assert isinstance(limit, dict) and float(limit["Amount"]) == 60.0, (
        f"AWS Budgets answered {limit!r} for the live budget, expected its 60 USD limit"
    )

    budgets.delete_budget(AccountId=ctx.account, BudgetName=budget)
    refused = _poll(lambda: _describe_budget(budgets, ctx.account, budget),
                    lambda v: isinstance(v, tuple))
    want = ("NotFoundException", f"Unable to get budget: {budget} - the budget doesn't exist.")
    assert refused == want, f"DescribeBudget after deletion answered {refused!r}, want {want!r}"

    orphan = _product_budgets(sc, product_id)
    assert orphan == [{"BudgetName": budget}], (
        f"after the budget was deleted the product reports {orphan!r}, expected the name alone"
    )
    listed = [b["BudgetName"] for b in sc.list_budgets_for_resource(ResourceId=product_id)["Budgets"]]
    assert listed == [budget], f"ListBudgetsForResource after deletion lists {listed!r}"

    sc.disassociate_budget_from_resource(BudgetName=budget, ResourceId=product_id)
    cleared = _poll(lambda: _product_budgets(sc, product_id), lambda v: v == [])
    assert cleared == [], f"after disassociation the product still reports {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
