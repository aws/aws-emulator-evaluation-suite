"""configuration-aggregator-second-account-source-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'configuration-aggregator-second-account-source-rejected'
GROUP = 'validation'
SERVICES = ['config']

_MISSING = (
    "The configuration aggregator does not exist. Check the configuration aggregator name "
    "and try again."
)
# AWS renders the refused list as server-side object references it never returns elsewhere,
# so only the text around that rendering is known to the caller.
_TOO_MANY_HEAD = "1 validation error detected: Value '["
_TOO_MANY_TAIL = (
    "]' at 'accountAggregationSources' failed to satisfy constraint: "
    "Member must have length less than or equal to 1"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_absent(cfg, name: str, ctx) -> tuple[str, str]:
    """Describe ``name`` until it is refused as unknown, within the check's time left."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + min(60.0, max(left - 20.0, 5.0))
    while True:
        try:
            got = cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[name])
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code", ""), err.get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"deleted aggregator still described: {got['ConfigurationAggregators']!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An aggregator takes at most one account aggregation source: two are refused with
    ValidationException and nothing is stored, while one source naming the caller's own
    account is stored, read back as sent, and gone after delete.
    """
    cfg = ctx.client("config")
    name = ctx.unique_name("sim2real-behav-aggsrc-")
    home = {"AccountIds": [ctx.account], "AllAwsRegions": False, "AwsRegions": [ctx.region]}
    everywhere = {"AccountIds": [ctx.account], "AllAwsRegions": True}
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # Registered before the refused call so a target that wrongly accepts it is still cleaned.
    ctx.on_cleanup(_teardown(
        lambda n=name: cfg.delete_configuration_aggregator(ConfigurationAggregatorName=n),
        "NoSuchConfigurationAggregatorException",
    ))

    code, msg = _refusal(lambda: cfg.put_configuration_aggregator(
        ConfigurationAggregatorName=name, AccountAggregationSources=[home, everywhere],
        Tags=tag,
    ))
    assert code == "ValidationException", f"two sources refused with {code!r}: {msg!r}"
    assert msg.startswith(_TOO_MANY_HEAD) and msg.endswith(_TOO_MANY_TAIL), (
        f"two sources refused with message {msg!r}"
    )

    code, msg = _refusal(
        lambda: cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[name])
    )
    assert (code, msg) == ("NoSuchConfigurationAggregatorException", _MISSING), (
        f"after the refused put the aggregator read back as {(code, msg)!r}, expected absent"
    )

    made = cfg.put_configuration_aggregator(
        ConfigurationAggregatorName=name, AccountAggregationSources=[home], Tags=tag,
    )["ConfigurationAggregator"]
    arn = made["ConfigurationAggregatorArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:config:{re.escape(ctx.region)}:{ctx.account}:config-aggregator/"
        r"config-aggregator-[a-z0-9]+",
        arn,
    ), f"aggregator ARN has an unexpected form: {arn!r}"

    read = cfg.describe_configuration_aggregators(ConfigurationAggregatorNames=[name])
    aggs = read["ConfigurationAggregators"]
    assert [a["ConfigurationAggregatorName"] for a in aggs] == [name], (
        f"describe by name returned {[a['ConfigurationAggregatorName'] for a in aggs]!r}"
    )
    assert aggs[0]["ConfigurationAggregatorArn"] == arn, (
        f"described ARN {aggs[0]['ConfigurationAggregatorArn']!r} differs from the created one"
    )
    assert aggs[0]["AccountAggregationSources"] == [home], (
        f"stored sources {aggs[0]['AccountAggregationSources']!r}, expected exactly {[home]!r}"
    )

    cfg.delete_configuration_aggregator(ConfigurationAggregatorName=name)
    gone = _until_absent(cfg, name, ctx)
    assert gone == ("NoSuchConfigurationAggregatorException", _MISSING), (
        f"after delete the aggregator read back as {gone!r}"
    )
    code, msg = _refusal(
        lambda: cfg.delete_configuration_aggregator(ConfigurationAggregatorName=name)
    )
    assert (code, msg) == ("NoSuchConfigurationAggregatorException", _MISSING), (
        f"a second delete was refused with {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
