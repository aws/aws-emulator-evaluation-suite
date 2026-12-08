"""list-resolver-query-log-configs-unknown-filter-and-sort-keys-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-query-log-configs-unknown-filter-and-sort-keys-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, the per-request trace id cut from the
    message's end; an unexpected success raises.
    """
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        text = error.get("Message", "")
        fixed, marker, trace = text.partition(' Trace Id: "')
        return error["Code"], (fixed if marker and trace.endswith('"') else text)
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing query logging configurations accepts the Name filter key and sort key, and
    refuses an unknown filter key and an unknown sort key, each as InvalidParameterException.
    """
    r53r = ctx.client("route53resolver")
    absent = ctx.unique_name("sim2real-behav-r53r-noqlc-")
    by_name = [{"Name": "Name", "Values": [absent]}]

    listed = r53r.list_resolver_query_log_configs(
        Filters=by_name, SortBy="Name", SortOrder="ASCENDING", MaxResults=100
    )
    assert listed["ResolverQueryLogConfigs"] == [], (
        f"a Name filter on a name nothing carries matched {listed['ResolverQueryLogConfigs']!r}"
    )
    assert listed["TotalFilteredCount"] == 0, (
        f"TotalFilteredCount for an unmatched Name filter was {listed['TotalFilteredCount']!r}"
    )

    got = _refusal(lambda: r53r.list_resolver_query_log_configs(
        Filters=[{"Name": "Colour", "Values": [absent]}]
    ))
    assert got == (
        "InvalidParameterException", '[RSLVR-01004] The filter key "Colour" is invalid.'
    ), f"an unknown filter key was refused with {got!r}"

    got = _refusal(lambda: r53r.list_resolver_query_log_configs(
        Filters=by_name, SortBy="Colour"
    ))
    assert got == (
        "InvalidParameterException", "[RSLVR-01016] The value of the sort key is invalid."
    ), f"an unknown sort key was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
