"""put-anomaly-detector-members-read-back-by-describe."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-anomaly-detector-members-read-back-by-describe"
GROUP = "anomaly-detectors"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _utc(ts: datetime.datetime) -> datetime.datetime:
    return ts.astimezone(datetime.timezone.utc)


def _find(cw, namespace: str, metric: str) -> list:
    found = []
    pages = cw.get_paginator("describe_anomaly_detectors").paginate(
        Namespace=namespace, MetricName=metric
    )
    for page in pages:
        found.extend(page["AnomalyDetectors"])
    return found


def _await(cw, namespace: str, metric: str, ready, what: str) -> list:
    deadline = time.monotonic() + 60
    found = _find(cw, namespace, metric)
    while not ready(found):
        assert time.monotonic() < deadline, f"{what}; Describe returned {found!r}"
        time.sleep(2)
        found = _find(cw, namespace, metric)
    return found


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAnomalyDetectors returns every member PutAnomalyDetector set on a single-metric
    detector, Configuration included: excluded range, timezone, adaptation speed and outlier
    filtering, plus MetricCharacteristics. Re-putting it replaces the Configuration in place.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2Real/AnomalyEcho")
    metric = "QueueDepth"
    dims = [{"Name": "Fleet", "Value": "blue"}, {"Name": "Shard", "Value": "7"}]
    single = {"Namespace": namespace, "MetricName": metric, "Dimensions": dims, "Stat": "p90"}
    start = datetime.datetime(2026, 1, 3, 4, 0, tzinfo=datetime.timezone.utc)
    end = datetime.datetime(2026, 1, 3, 9, 30, tzinfo=datetime.timezone.utc)
    config = {
        "ExcludedTimeRanges": [{"StartTime": start, "EndTime": end}],
        "MetricTimezone": "Asia/Tokyo",
        "AdaptationSpeed": "SLOW",
        "OutlierFilteringStrength": "STRICT",
    }

    cw.put_anomaly_detector(
        SingleMetricAnomalyDetector=single,
        Configuration=config,
        MetricCharacteristics={"PeriodicSpikes": True},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cw.delete_anomaly_detector(SingleMetricAnomalyDetector=single),
            "ResourceNotFoundException",
        )
    )

    found = _await(cw, namespace, metric, lambda f: len(f) >= 1, "the detector never listed")
    assert len(found) == 1, f"expected one detector on the new metric, Describe returned {found!r}"
    det = found[0]
    got_single = det["SingleMetricAnomalyDetector"]
    assert got_single["Namespace"] == namespace and got_single["MetricName"] == metric, (
        f"SingleMetricAnomalyDetector read back as {got_single!r}"
    )
    assert sorted(got_single["Dimensions"], key=lambda d: d["Name"]) == dims, (
        f"Dimensions read back as {got_single['Dimensions']!r}, expected {dims!r}"
    )
    assert got_single["Stat"] == "p90", f"Stat read back as {got_single['Stat']!r}"
    assert det["MetricCharacteristics"] == {"PeriodicSpikes": True}, (
        f"MetricCharacteristics read back as {det.get('MetricCharacteristics')!r}"
    )
    got_cfg = det["Configuration"]
    ranges = [(_utc(r["StartTime"]), _utc(r["EndTime"])) for r in got_cfg["ExcludedTimeRanges"]]
    assert ranges == [(start, end)], f"ExcludedTimeRanges read back as {ranges!r}"
    assert got_cfg["MetricTimezone"] == "Asia/Tokyo", (
        f"MetricTimezone read back as {got_cfg.get('MetricTimezone')!r}"
    )
    assert got_cfg["AdaptationSpeed"] == "SLOW", (
        f"AdaptationSpeed read back as {got_cfg.get('AdaptationSpeed')!r}"
    )
    assert got_cfg["OutlierFilteringStrength"] == "STRICT", (
        f"OutlierFilteringStrength read back as {got_cfg.get('OutlierFilteringStrength')!r}"
    )

    cw.put_anomaly_detector(
        SingleMetricAnomalyDetector=single,
        Configuration={"AdaptationSpeed": "FAST", "OutlierFilteringStrength": "MINIMAL"},
        MetricCharacteristics={"PeriodicSpikes": True},
    )
    again = _await(
        cw, namespace, metric,
        lambda f: any(d.get("Configuration", {}).get("AdaptationSpeed") == "FAST" for d in f),
        "the re-put Configuration never read back",
    )
    assert len(again) == 1, f"re-putting the same metric left {len(again)} detectors: {again!r}"
    cfg2 = again[0]["Configuration"]
    assert (cfg2["AdaptationSpeed"], cfg2["OutlierFilteringStrength"]) == ("FAST", "MINIMAL"), (
        f"after the re-put the Configuration read back as {cfg2!r}"
    )
    assert cfg2.get("ExcludedTimeRanges", []) == [], (
        f"the re-put omitted ExcludedTimeRanges but Describe still returned "
        f"{cfg2['ExcludedTimeRanges']!r}"
    )
    assert cfg2.get("MetricTimezone") != "Asia/Tokyo", (
        f"the re-put omitted MetricTimezone but Describe still returned {cfg2['MetricTimezone']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
