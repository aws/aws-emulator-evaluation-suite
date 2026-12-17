"""describe-aggregators-with-one-unknown-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-aggregators-with-one-unknown-name-rejected"
GROUP = "pagination"
SERVICES = ["config"]

_MISSING = (
    "At least one of the configuration aggregators does not exist. "
    "Check the configuration aggregator names and try again."
)


def _throttle_safe(fn, attempts: int = 6):
    """Run ``fn``; a ThrottlingException backs off and retries, any other error propagates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (2 ** attempt), 16.0))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeConfigurationAggregators naming an existing aggregator beside one never created is
    refused whole, not answered with the one that exists; that one alone still describes.
    """
    cfg = ctx.client("config")
    real = ctx.unique_name("sim2real-aggmix-")
    ghost = ctx.unique_name("sim2real-aggmix-absent-")
    arn = _throttle_safe(
        lambda: cfg.put_configuration_aggregator(
            ConfigurationAggregatorName=real,
            AccountAggregationSources=[
                {"AccountIds": [ctx.account], "AwsRegions": [ctx.region], "AllAwsRegions": False}
            ],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )["ConfigurationAggregator"]["ConfigurationAggregatorArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: _throttle_safe(
                lambda: cfg.delete_configuration_aggregator(ConfigurationAggregatorName=real)
            ),
            "NoSuchConfigurationAggregatorException",
        )
    )

    # The positive control: the existing aggregator alone, polled until a read sees the write.
    deadline = time.monotonic() + 60
    while True:
        try:
            alone = cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[real])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "NoSuchConfigurationAggregatorException", "ThrottlingException"
            ) or time.monotonic() > deadline:
                raise
            time.sleep(2)
    items = alone["ConfigurationAggregators"]
    assert [a["ConfigurationAggregatorArn"] for a in items] == [arn], (
        f"describing the existing aggregator alone returned {len(items)} item(s)"
    )

    got = _error(
        lambda: cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[real, ghost])
    )
    assert got == ("NoSuchConfigurationAggregatorException", _MISSING), (
        f"naming one existing and one absent aggregator was answered {got!r}"
    )

    got = _error(
        lambda: cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[ghost, real])
    )
    assert got == ("NoSuchConfigurationAggregatorException", _MISSING), (
        f"with the absent name first, the request was answered {got!r}"
    )

    again = _throttle_safe(
        lambda: cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[real])
    )["ConfigurationAggregators"]
    assert [a["ConfigurationAggregatorName"] for a in again] == [real], (
        f"after the refusals the existing aggregator described as {len(again)} item(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
