"""p90-alarm-withholds-on-one-outlier-where-a-maximum-alarm-fires."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "p90-alarm-withholds-on-one-outlier-where-a-maximum-alarm-fires"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch"]

_PERIOD = 10
_THRESHOLD = 15000.0
# Per period: nine healthy frames and ONE slow dependency call. p90 stays healthy; Maximum does not.
_VALUES = [3000.0, 19000.0]
_COUNTS = [9.0, 1.0]


# timing:real-time — metric: 10 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """One outlier per period fires a Maximum alarm and leaves the identical p90 alarm OK.

    Maximum reaching ALARM proves the samples were published and evaluated; p90, over the same
    periods, must reach OK citing a value under the threshold and recording no ALARM transition.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = _dims("FrameQuartzLag")
    p90 = ctx.unique_name("sim2real-latency-p90-")
    mx = ctx.unique_name("sim2real-latency-max-")
    common = {"Namespace": namespace, "MetricName": "Time", "Dimensions": dims,
              "Period": _PERIOD, "EvaluationPeriods": 1, "Threshold": _THRESHOLD,
              "ComparisonOperator": "GreaterThanThreshold", "TreatMissingData": "notBreaching",
              "ActionsEnabled": False}
    cw.put_metric_alarm(Tags=_TAGS, AlarmName=p90, ExtendedStatistic="p90", **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[p90]))
    cw.put_metric_alarm(Tags=_TAGS, AlarmName=mx, Statistic="Maximum", **common)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[mx]))

    written: set[datetime] = set()

    def publish():
        epoch = int(time.time())
        b = datetime.fromtimestamp(epoch - epoch % _PERIOD, tz=timezone.utc)
        for bb in (b, b - timedelta(seconds=_PERIOD)):
            if bb not in written:
                cw.put_metric_data(Namespace=namespace, MetricData=[
                    {"MetricName": "Time", "Dimensions": dims, "Timestamp": bb, "Values": _VALUES,
                     "Counts": _COUNTS, "Unit": "Milliseconds", "StorageResolution": 1}])
                written.add(bb)

    def states():
        return (_alarm(cw, mx)["StateValue"], _alarm(cw, p90)["StateValue"])

    deadline = time.monotonic() + _POLL_DEADLINE_S
    while True:
        publish()
        last = states()
        if last[0] == "ALARM" and last[1] != "INSUFFICIENT_DATA":
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"(Maximum, p90) alarms never both evaluated; last {last!r}")
        time.sleep(2.0)
    assert last == ("ALARM", "OK"), (
        f"one outlier per period should fire Maximum and leave p90 OK; (Maximum, p90) = {last!r}"
    )
    a = _alarm(cw, p90)
    rd = json.loads(a["StateReasonData"])
    assert rd["statistic"] == "p90" and rd["evaluatedDatapoints"], f"p90 alarm reason data {rd!r}"
    for dp in rd["evaluatedDatapoints"]:
        assert dp["value"] < _THRESHOLD and dp["sampleCount"] == sum(_COUNTS), (
            f"the p90 alarm evaluated {dp!r}; expected a value under {_THRESHOLD} over "
            f"{sum(_COUNTS)} samples"
        )
    history = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=p90, HistoryItemType="StateUpdate"):
        history.extend(json.loads(i["HistoryData"])["newState"]["stateValue"]
                       for i in page["AlarmHistoryItems"])
    assert "ALARM" not in history, f"the p90 alarm recorded an ALARM transition: {history!r}"


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None."""
    for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNames=[name], AlarmTypes=["MetricAlarm"]
    ):
        for a in page["MetricAlarms"]:
            if a["AlarmName"] == name:
                return a
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
