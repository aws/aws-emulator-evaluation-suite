"""revenue-time-series-lowercase-currency-mode-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revenue-time-series-lowercase-currency-mode-rejected"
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
    """GetRevenueStatisticsTimeSeries matches CurrencyMode values case-sensitively: TEST and
    REAL are accepted, while the same word in lower case is refused as an unknown value.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-traffic-monetization-analytics.html
    """
    # Monetization statistics exist only for the CLOUDFRONT scope, served in us-east-1.
    waf = ctx.client("wafv2", region="us-east-1")
    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {"StartTime": end - dt.timedelta(days=2), "EndTime": end}

    def series(mode: str) -> dict:
        return waf.get_revenue_statistics_time_series(
            Scope="CLOUDFRONT", TimeWindow=window, Currency="USDC", Interval="HOURLY",
            StatisticType="DATE_HISTOGRAM",
            Filters=[{"Name": "CurrencyMode", "Values": [mode]}],
        )

    upper = series("TEST")
    assert isinstance(upper.get("DataPoints"), list), (
        f"the TEST series carries no DataPoints list: {sorted(upper)!r}"
    )

    got = _refusal(lambda: series("test"))
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: Invalid value 'test' for filter 'CurrencyMode'. Allowed: [REAL, TEST], "
        "field: SCOPE_VALUE, parameter: test",
    ), f"a lower-case CurrencyMode value gave {got!r}"

    real = series("REAL")
    assert isinstance(real.get("DataPoints"), list), (
        f"the REAL series carries no DataPoints list: {sorted(real)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
