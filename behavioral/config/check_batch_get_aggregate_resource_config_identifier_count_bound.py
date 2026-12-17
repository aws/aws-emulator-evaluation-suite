"""batch-get-aggregate-resource-config-identifier-count-bound."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-aggregate-resource-config-identifier-count-bound'
GROUP = 'validation'
SERVICES = ['config']

_ABSENT_AGGREGATOR = (
    "The configuration aggregator does not exist. "
    "Check the configuration aggregator name and try again."
)
# The refusal echoes the submitted list, rendered per item by the service, between these fixed ends.
_HEAD = "1 validation error detected: Value '["
_TAIL = (
    "]' at 'resourceIdentifiers' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


def _identifiers(ctx, count: int) -> list[dict]:
    return [
        {
            "SourceAccountId": ctx.account,
            "SourceRegion": ctx.region,
            "ResourceType": "AWS::SQS::Queue",
            "ResourceId": f"absent-queue-{i:03d}",
        }
        for i in range(count)
    ]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetAggregateResourceConfig checks the ResourceIdentifiers count before the aggregator
    lookup: 100 identifiers reach the lookup and are refused as an absent aggregator, while 101
    are refused with a ValidationException naming the 100-entry bound.
    """
    cfg = ctx.client("config")
    aggregator = ctx.unique_name("absent-agg-")

    code, message = _refusal(
        lambda: cfg.batch_get_aggregate_resource_config(
            ConfigurationAggregatorName=aggregator, ResourceIdentifiers=_identifiers(ctx, 100)
        )
    )
    assert code == "NoSuchConfigurationAggregatorException", (
        f"100 identifiers were refused with {code!r}, not NoSuchConfigurationAggregatorException"
    )
    assert message == _ABSENT_AGGREGATOR, f"100 identifiers were refused with {message!r}"

    code, message = _refusal(
        lambda: cfg.batch_get_aggregate_resource_config(
            ConfigurationAggregatorName=aggregator, ResourceIdentifiers=_identifiers(ctx, 101)
        )
    )
    assert code == "ValidationException", (
        f"101 identifiers were refused with {code!r}, not ValidationException"
    )
    assert message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"101 identifiers were refused with an unexpected message: {message[:120]!r} ... {message[-120:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
