"""offering-rates-product-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'offering-rates-product-outside-enum-rejected'
GROUP = 'validation'
SERVICES = ['savingsplans']

# The product types the API model declares; the refusal lists only values from this set.
_MODEL_PRODUCTS = {
    "DMS", "DSQL", "DocDB", "DynamoDB", "EC2", "ElastiCache", "Fargate", "Keyspaces", "Lambda",
    "Neptune", "OpenSearch", "RDS", "SageMaker", "Timestream",
}
# Long-standing product types the refusal always names among its allowed values.
_CORE_PRODUCTS = {"EC2", "Fargate", "Lambda", "RDS", "SageMaker"}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _assert_enum_refusal(sp, product: str) -> None:
    """A product filter value outside the set is refused, naming the value and the allowed set."""
    code, msg = _refusal(
        lambda: sp.describe_savings_plans_offering_rates(products=[product], maxResults=1)
    )
    assert code == "ValidationException", f"products=[{product!r}] was refused with {code!r}"
    head = (
        f"1 validation error detected: Value '[{product}]' at 'baseRequest.products' failed to "
        "satisfy constraint: Member must satisfy enum value set: ["
    )
    # The set is listed in no fixed order, so the text around it is compared exactly and the
    # listed values as a set.
    assert msg[: len(head)] == head and msg[-1:] == "]", (
        f"products=[{product!r}] refusal message was {msg!r}"
    )
    listed = [v.strip(" ,]") for v in msg[len(head):-1].split(",")]
    assert len(listed) == len(set(listed)), (
        f"products=[{product!r}] refusal listed a value twice: {sorted(listed)!r}"
    )
    assert _CORE_PRODUCTS <= set(listed) <= _MODEL_PRODUCTS, (
        f"products=[{product!r}] refusal listed {sorted(listed)!r}"
    )
    assert product not in listed, f"products=[{product!r}] refusal listed the rejected value"


def _assert_rates_for(sp, product: str) -> None:
    """A product filter value is accepted and every rate returned belongs to that product."""
    page = sp.describe_savings_plans_offering_rates(products=[product], maxResults=5)
    kinds = [r.get("productType") for r in page.get("searchResults", [])]
    assert kinds, f"products=[{product!r}] returned no rates: {page.get('searchResults')!r}"
    assert set(kinds) == {product}, f"products=[{product!r}] returned product types {kinds!r}"


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An offering-rate product filter outside the product enum, or a product in lower case, is
    refused with ValidationException; Lambda and OpenSearch are accepted and filter the rates.
    """
    sp = ctx.client("savingsplans")

    _assert_rates_for(sp, "Lambda")
    _assert_enum_refusal(sp, "ECS")
    _assert_enum_refusal(sp, "lambda")
    _assert_rates_for(sp, "OpenSearch")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
