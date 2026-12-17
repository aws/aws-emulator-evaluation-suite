"""revenue-summary-currency-mode-with-two-values-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revenue-summary-currency-mode-with-two-values-rejected"
GROUP = "monetization-filters"
SERVICES = ["wafv2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The CurrencyMode filter of GetRevenueStatisticsSummary takes exactly one value: REAL alone
    reads the same as no filter, TEST alone is accepted, and both values together are refused.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-traffic-monetization-analytics.html
    """
    # Monetization statistics exist only for the CLOUDFRONT scope, served in us-east-1.
    waf = ctx.client("wafv2", region="us-east-1")
    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {"StartTime": end - dt.timedelta(days=3), "EndTime": end}

    def summary(*modes: str) -> dict:
        args = {"Scope": "CLOUDFRONT", "TimeWindow": window, "Currency": "USDC"}
        if modes:
            args["Filters"] = [{"Name": "CurrencyMode", "Values": list(modes)}]
        return waf.get_revenue_statistics_summary(**args)["RevenueBreakdown"]

    real = summary("REAL")
    default = summary()
    assert default == real, (
        f"an unfiltered summary {default!r} differs from the CurrencyMode REAL summary {real!r}"
    )
    summary("TEST")

    got = _refusal(lambda: summary("REAL", "TEST"))
    assert got == (
        "WAFInvalidParameterException",
        "CurrencyMode filter allows only one value, got: [REAL, TEST]",
    ), f"two CurrencyMode values gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
