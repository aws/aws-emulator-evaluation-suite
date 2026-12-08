"""list-resolver-query-log-configs-unissued-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-query-log-configs-unissued-next-token-rejected"
GROUP = "pagination"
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
    """A NextToken that no listing issued is refused as InvalidParameterException naming
    NextToken, while the same filtered request without a token is answered.
    """
    r53r = ctx.client("route53resolver")
    absent = ctx.unique_name("sim2real-behav-r53r-noqlc-")
    by_name = [{"Name": "Name", "Values": [absent]}]

    listed = r53r.list_resolver_query_log_configs(Filters=by_name, MaxResults=5)
    assert listed["ResolverQueryLogConfigs"] == [], (
        f"a Name filter on a name nothing carries matched {listed['ResolverQueryLogConfigs']!r}"
    )
    assert "NextToken" not in listed, (
        f"an empty filtered listing returned a NextToken: {listed.get('NextToken')!r}"
    )

    got = _refusal(lambda: r53r.list_resolver_query_log_configs(
        Filters=by_name, MaxResults=5, NextToken="not-a-real-pagination-token"
    ))
    assert got == (
        "InvalidParameterException", "[RSLVR-00301] The value of NextToken is invalid."
    ), f"an unissued NextToken was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
