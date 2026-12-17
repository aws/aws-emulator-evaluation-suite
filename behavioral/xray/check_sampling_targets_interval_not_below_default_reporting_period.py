"""sampling-targets-interval-not-below-default-reporting-period."""
from __future__ import annotations

import secrets
import time
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "sampling-targets-interval-not-below-default-reporting-period"
GROUP = "sampling-targets"
SERVICES = ["xray"]

#: The reporting period a client uses until X-Ray assigns one; X-Ray may only lengthen it.
_DEFAULT_INTERVAL_S = 10
_FIXED_RATE = 0.25


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSamplingTargets answers reported statistics for a rule with a target whose Interval is
    whole seconds and never shorter than the default 10-second reporting period.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-api-sampling.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xr-")
    client_id = secrets.token_hex(12)
    xr.create_sampling_rule(
        SamplingRule={
            "RuleName": name,
            "ResourceARN": "*",
            "Priority": 9200,
            "FixedRate": _FIXED_RATE,
            "ReservoirSize": 3,
            "ServiceName": name,
            "ServiceType": "*",
            "Host": "*",
            "HTTPMethod": "*",
            "URLPath": "*",
            "Version": 1,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: xr.delete_sampling_rule(RuleName=n))

    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        answer = xr.get_sampling_targets(
            SamplingStatisticsDocuments=[{
                "RuleName": name,
                "ClientID": client_id,
                "Timestamp": datetime.now(timezone.utc),
                "RequestCount": 40,
                "SampledCount": 12,
                "BorrowCount": 1,
            }]
        )
        mine = [d for d in answer["SamplingTargetDocuments"] if d["RuleName"] == name]
        # A target may omit Interval until X-Ray has assigned the client a reporting period.
        if mine and "Interval" in mine[0]:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no sampling target with an Interval for rule {name!r} within {cap:.0f}s; "
                f"last answer {answer!r}"
            )
        # The rule propagates, and X-Ray assigns a period, a few reports after the rule is created.
        time.sleep(2.0)

    assert answer["UnprocessedStatistics"] == [], (
        f"statistics for the check's own live rule were not processed: "
        f"{answer['UnprocessedStatistics']!r}"
    )
    assert len(mine) == 1, f"expected one target for rule {name!r}, got {mine!r}"
    target = mine[0]
    assert target["FixedRate"] == _FIXED_RATE, (
        f"the target's FixedRate is {target.get('FixedRate')!r}, not the rule's {_FIXED_RATE}"
    )
    interval = target["Interval"]
    assert isinstance(interval, int), f"Interval must be whole seconds, got {interval!r}"
    assert interval >= _DEFAULT_INTERVAL_S, (
        f"Interval {interval!r} is shorter than the default {_DEFAULT_INTERVAL_S}-second "
        f"reporting period; X-Ray may only assign a longer one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
