"""second-budget-on-product-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-budget-on-product-rejected"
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


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call()`` raises; a success fails, naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget_names(sc, resource_id: str) -> list:
    """Every budget name ListBudgetsForResource reports for ``resource_id``, across pages."""
    names, token = [], None
    while True:
        page = sc.list_budgets_for_resource(
            ResourceId=resource_id, **({"PageToken": token} if token else {}))
        names.extend(b["BudgetName"] for b in page["Budgets"])
        token = page.get("NextPageToken")
        if not token:
            return names


def _settle(read, want, timeout_s: float = 60.0):
    """Poll ``read()`` every 2 s until it equals ``want``; the last value is quoted on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {want!r} within {timeout_s:.0f}s, last read {got!r}")
        time.sleep(2)


def _new_budget(ctx, budgets, label: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-scb-{label}-")
    budgets.create_budget(AccountId=ctx.account, Budget={
        "BudgetName": name, "BudgetType": "COST", "TimeUnit": "MONTHLY",
        "BudgetLimit": {"Amount": "20", "Unit": "USD"},
    }, ResourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda n=name: budgets.delete_budget(AccountId=ctx.account, BudgetName=n),
        "NotFoundException"))
    _visible_budget(budgets, ctx.account, name)
    return name


def _new_product(ctx, sc, url: str, label: str) -> str:
    """A product with one template version, enough to carry a budget association."""
    product_id = sc.create_product(
        Name=ctx.unique_name(f"sim2real-xsvc-scb-{label}-"), Owner="catalog-team",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda p=product_id: sc.delete_product(Id=p),
                             "ResourceNotFoundException"))
    assert product_id.startswith("prod-"), f"product id {product_id!r} lacks the prod- prefix"
    return product_id


def _associate(ctx, sc, budget: str, product_id: str) -> None:
    ctx.on_cleanup(_teardown(
        lambda b=budget, p=product_id: sc.disassociate_budget_from_resource(
            BudgetName=b, ResourceId=p),
        "ResourceNotFoundException"))
    sc.associate_budget_with_resource(BudgetName=budget, ResourceId=product_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A product holds one budget: associating a second, different budget is refused and leaves
    the first in place, the same budget attaches to another product, and once the first budget is
    disassociated the identical call succeeds.
    """
    budgets = ctx.client("budgets")
    sc = ctx.client("servicecatalog")
    held = _new_budget(ctx, budgets, "held")
    extra = _new_budget(ctx, budgets, "extra")
    url = _template_url(ctx, ctx.client("s3"))
    target = _new_product(ctx, sc, url, "target")
    twin = _new_product(ctx, sc, url, "twin")

    _associate(ctx, sc, held, target)
    _settle(lambda: _budget_names(sc, target), [held])

    # The extra budget's cleanup on the target is registered before the call that must fail.
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_budget_from_resource(BudgetName=extra, ResourceId=target),
        "ResourceNotFoundException"))
    got = _refusal(lambda: sc.associate_budget_with_resource(BudgetName=extra, ResourceId=target))
    want = ("DuplicateResourceException", f"BudgetAssociation already exists on resource {target}")
    assert got == want, f"a second budget on a product answered {got!r}, expected {want!r}"

    listed = _budget_names(sc, target)
    assert listed == [held], f"after the refusal the product lists budgets {listed!r}, want {[held]!r}"
    described = sc.describe_product_as_admin(Id=target)["Budgets"]
    assert described == [{"BudgetName": held}], (
        f"DescribeProductAsAdmin reports budgets {described!r}, expected only {held!r}"
    )

    # The refused budget is not unusable: a product without a budget accepts it.
    _associate(ctx, sc, extra, twin)
    _settle(lambda: _budget_names(sc, twin), [extra])

    # Freeing the product's one slot lets the identical association through.
    sc.disassociate_budget_from_resource(BudgetName=held, ResourceId=target)
    _settle(lambda: _budget_names(sc, target), [])
    sc.associate_budget_with_resource(BudgetName=extra, ResourceId=target)
    _settle(lambda: _budget_names(sc, target), [extra])
    described = sc.describe_product_as_admin(Id=target)["Budgets"]
    assert described == [{"BudgetName": extra}], (
        f"after the swap DescribeProductAsAdmin reports {described!r}, expected only {extra!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
