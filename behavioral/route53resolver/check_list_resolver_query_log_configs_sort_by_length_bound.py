"""list-resolver-query-log-configs-sort-by-length-bound."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-query-log-configs-sort-by-length-bound"
GROUP = "validation"
SERVICES = ["route53resolver"]

# Resolver appends a per-request X-Ray trace id to some messages; only the text before it is fixed.
_TRACE_SUFFIX = re.compile(r' Trace Id: "[^"]*"$')


def _refused_with(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises, any trailing trace id removed.

    A call that succeeds raises, quoting what it returned.
    """
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _TRACE_SUFFIX.sub("", err.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SortBy on ListResolverQueryLogConfigs is bounded to 1..64 characters: 1 and 64 pass the
    length check and reach the sort-key check, while 0 and 65 are refused by the length constraint.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListResolverQueryLogConfigs.html
    """
    resolver = ctx.client("route53resolver")
    # The SDK refuses an empty SortBy locally; this client lets the service judge it.
    unchecked = ctx.client("route53resolver", config=Config(parameter_validation=False))
    nothing = [{"Name": "Name", "Values": [ctx.unique_name("sim2real-behav-qlc-sortby-")]}]

    sorted_empty = resolver.list_resolver_query_log_configs(Filters=nothing, SortBy="CreationTime")
    assert sorted_empty["ResolverQueryLogConfigs"] == [], (
        f"a Name filter no configuration carries matched {sorted_empty['ResolverQueryLogConfigs']!r}"
    )
    assert sorted_empty["TotalFilteredCount"] == 0, (
        f"TotalFilteredCount for that filter was {sorted_empty['TotalFilteredCount']!r}, not 0"
    )

    unknown_key = ("InvalidParameterException", "[RSLVR-01016] The value of the sort key is invalid.")
    for size in (1, 64):
        key = "K" * size
        got = _refused_with(
            lambda k=key: unchecked.list_resolver_query_log_configs(Filters=nothing, SortBy=k)
        )
        assert got == unknown_key, (
            f"a {size}-character SortBy within the length bound was refused with {got!r}, "
            f"expected the unknown-sort-key refusal {unknown_key!r}"
        )

    too_long = "K" * 65
    got = _refused_with(
        lambda: unchecked.list_resolver_query_log_configs(Filters=nothing, SortBy=too_long)
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'sortBy' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"a 65-character SortBy was refused with {got!r}, expected {expected!r}"

    got = _refused_with(
        lambda: unchecked.list_resolver_query_log_configs(Filters=nothing, SortBy="")
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value '' at 'sortBy' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == expected, f"an empty SortBy was refused with {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
