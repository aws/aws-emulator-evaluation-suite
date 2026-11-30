"""put-metric-data-into-aws-reserved-namespace-rejected."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "put-metric-data-into-aws-reserved-namespace-rejected"
GROUP = "reserved-namespace"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:metrics", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller cannot forge a service metric: PutMetricData into AWS/Redshift is refused.

    Both 'AWS/Redshift' and 'aws/Redshift' get InvalidParameterValue and leave nothing readable;
    the same datum under a caller-owned namespace is accepted and read back.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    dims = [{"Name": "ClusterIdentifier", "Value": cluster}]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    datum = {"MetricName": "HealthStatus", "Dimensions": dims, "Value": 1.0, "Timestamp": now}

    for namespace in ("AWS/Redshift", "aws/Redshift"):
        code, message = _error(lambda ns=namespace: cw.put_metric_data(Namespace=ns, MetricData=[datum]))
        assert code == "InvalidParameterValue", (
            f"PutMetricData into reserved namespace {namespace!r} should be InvalidParameterValue, "
            f"got {code!r}"
        )
        # The message names the reserved prefix in its canonical spelling, whatever the caller sent.
        want = "The value AWS/ for parameter Namespace is invalid."
        assert message == want, f"reserved namespace {namespace!r}: message {message!r}, expected {want!r}"

    own = f"{cluster}/Redshift"
    cw.put_metric_data(Namespace=own, MetricData=[datum])
    window = {"StartTime": now - timedelta(minutes=5), "EndTime": now + timedelta(minutes=5),
              "Period": 60, "Statistics": ["SampleCount", "Maximum"]}
    points = _poll(
        lambda: cw.get_metric_statistics(Namespace=own, MetricName="HealthStatus",
                                         Dimensions=dims, **window)["Datapoints"],
        lambda p: p != [], timeout_s=180, interval_s=5,
        description=f"the control datum readable under {own!r}",
    )
    assert [(p["SampleCount"], p["Maximum"]) for p in points] == [(1.0, 1.0)], (
        f"the control namespace should hold exactly the one datum published, got {points!r}"
    )
    forged = cw.get_metric_statistics(Namespace="AWS/Redshift", MetricName="HealthStatus",
                                      Dimensions=dims, **window)["Datapoints"]
    assert forged == [], f"the rejected datum must not be readable under AWS/Redshift: {forged!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError fn() raises; RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
