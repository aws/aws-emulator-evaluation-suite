"""describe-anomaly-detectors-max-results-pages-each-detector-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-anomaly-detectors-max-results-pages-each-detector-once"
GROUP = "pagination"
SERVICES = ["cloudwatch"]

_STATS = ["Average", "Maximum", "Sum"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stats_listed(cw, namespace):
    """Every Stat listed for the namespace in one unpaginated read."""
    resp = cw.describe_anomaly_detectors(Namespace=namespace, MaxResults=100)
    return sorted(d["SingleMetricAnomalyDetector"]["Stat"] for d in resp["AnomalyDetectors"]), resp


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAnomalyDetectors with MaxResults=1, followed through each issued NextToken,
    returns every detector of a namespace exactly once, and the last page carries no token.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAnomalyDetectors.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cw-adpage-")

    for stat in _STATS:
        detector = {"Namespace": namespace, "MetricName": "Latency", "Stat": stat}
        cw.put_anomaly_detector(SingleMetricAnomalyDetector=detector)
        ctx.on_cleanup(_teardown(
            lambda d=detector: cw.delete_anomaly_detector(SingleMetricAnomalyDetector=d),
            "ResourceNotFoundException",
        ))

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 10.0)))
    while True:
        listed, single = _stats_listed(cw, namespace)
        if listed == _STATS:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the namespace lists detectors with stats {listed!r}, expected {_STATS!r}")
        time.sleep(1.0)
    assert "NextToken" not in single, f"a 100-result read of 3 detectors still returned a NextToken: {single!r}"

    pages = []
    kwargs = {"Namespace": namespace, "MaxResults": 1}
    while True:
        resp = cw.describe_anomaly_detectors(**kwargs)
        pages.append(resp)
        if "NextToken" not in resp:
            break
        assert len(pages) < 8, f"paging 3 detectors by 1 still had a NextToken after {len(pages)} pages"
        kwargs["NextToken"] = resp["NextToken"]

    sizes = [len(p["AnomalyDetectors"]) for p in pages]
    assert sizes == [1, 1, 1], f"MaxResults=1 over 3 detectors gave page sizes {sizes!r}, expected [1, 1, 1]"
    walked = [d["SingleMetricAnomalyDetector"]["Stat"] for p in pages for d in p["AnomalyDetectors"]]
    assert sorted(walked) == _STATS, f"the token walk returned stats {walked!r}, expected each of {_STATS!r} once"
    owners = {(d["SingleMetricAnomalyDetector"]["Namespace"], d["SingleMetricAnomalyDetector"]["MetricName"])
              for p in pages for d in p["AnomalyDetectors"]}
    assert owners == {(namespace, "Latency")}, f"the walk returned detectors of other metrics: {sorted(owners)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
