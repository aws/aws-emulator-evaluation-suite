"""cli-query-reads-the-alarm-configuration-the-diagnosis-needs."""

from __future__ import annotations

import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-query-reads-the-alarm-configuration-the-diagnosis-needs"
GROUP = "alarm-query"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The aws CLI's JMESPath projections read the alarm's eight diagnosis fields and its tracked operation.

    The CLI's own deserialisation and client-side JMESPath must print the row the SDK read implies."""
    require_tools("aws")
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    name = ctx.unique_name("sim2real-service-latency-")
    cw.put_metric_alarm(
        Tags=_TAGS, AlarmName=name, Namespace=namespace, MetricName="Time", Dimensions=_dims("FrameQuartzLag"),
        ExtendedStatistic="p90", Period=60, EvaluationPeriods=3, Threshold=15000.0,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData="ignore",
        Unit="Milliseconds", ActionsEnabled=False)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    # 'ignore' keeps the forced state over the never-published metric, so no evaluation reclaims
    # the ALARM between the SDK read and the CLI read.
    cw.set_alarm_state(AlarmName=name, StateValue="ALARM", StateReason="sim2real: firing")
    sdk = _poll(lambda: _alarm(cw, name), lambda a: a and a["StateValue"] == "ALARM",
                description="the alarm reads ALARM through the SDK")

    def cli(query):
        r = subprocess.run(
            ["aws", "cloudwatch", "describe-alarms", "--region", ctx.region, "--alarm-names", name,
             "--query", query, "--output", "text"],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f"aws cli failed rc={r.returncode}: {r.stderr[-400:]!r}"
        return r.stdout.strip()

    row = cli("MetricAlarms[0].[StateValue,Namespace,MetricName,ExtendedStatistic,Threshold,"
              "ComparisonOperator,EvaluationPeriods,Period]").split("\t")
    want = ["ALARM", namespace, "Time", "p90", "15000.0", "GreaterThanThreshold", "3", "60"]
    assert row == want, f"the CLI row is {row!r}, expected {want!r}"
    assert row[3] == sdk["ExtendedStatistic"] and float(row[4]) == sdk["Threshold"], (
        f"the CLI row {row!r} disagrees with the SDK read {sdk!r}"
    )
    op = cli("MetricAlarms[0].Dimensions[?Name=='Operation'].Value | [0]")
    assert op == "FrameQuartzLag", f"the Operation projection printed {op!r}, expected 'FrameQuartzLag'"


# ===== helpers =====
#: Every alarm this check creates carries this tag, so a leftover is findable by tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the scenario's service publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None. Paginated: the account may hold other alarms."""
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
