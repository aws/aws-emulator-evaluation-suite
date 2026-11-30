"""put-dashboard-with-a-metric-widget-missing-metrics-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "put-dashboard-with-a-metric-widget-missing-metrics-rejected"
GROUP = "dashboard-validation"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dashboard whose metric widget has no metrics is refused, stores nothing; a valid one round-trips.

    PutDashboard validates the body against the widget schema even though the model types it a string.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-flint-") + "/Flint"
    broken = ctx.unique_name("sim2real-flint-dash-bad-")
    good = ctx.unique_name("sim2real-flint-dash-")

    def _cleanup(name):
        def _go():
            # Raises on failure so a leak is reported; AWS tolerates an unknown name.
            cw.delete_dashboards(DashboardNames=[name])
        return _go

    ctx.on_cleanup(_cleanup(broken))
    bad_body = {"widgets": [{"type": "metric", "x": 0, "y": 0, "width": 24, "height": 6,
                             "properties": {"title": "End-to-End Latency"}}]}
    code, message = _error(lambda: cw.put_dashboard(DashboardName=broken,
                                                    DashboardBody=json.dumps(bad_body)))
    assert code == "InvalidParameterInput", (
        f"a metric widget with no metrics should be refused InvalidParameterInput, got {code!r}"
    )
    problems = [
        "Should have required property 'metrics'",
        "The metric widget should have specified a region and a data source or an alarm annotation",
        "Should have required property 'annotations'",
    ]
    want = (f"The dashboard body is invalid, there are {len(problems)} validation errors:\n"
            + json.dumps([{"dataPath": "/widgets/0/properties", "message": m} for m in problems],
                         indent=2))
    assert message == want, f"the metric-widget refusal reads {message!r}, expected {want!r}"
    code, message = _error(lambda: cw.get_dashboard(DashboardName=broken))
    assert code == "ResourceNotFound", (
        f"the refused dashboard {broken!r} should be unknown to GetDashboard, got {code!r}"
    )
    assert message == f"Dashboard {broken} does not exist", (
        f"GetDashboard on the refused name reads {message!r}"
    )

    body = {"widgets": [
        {"type": "metric", "x": 0, "y": 0, "width": 24, "height": 6,
         "properties": {"title": "End-to-End Latency vs Threshold", "region": ctx.region,
                        "view": "timeSeries", "stat": "p90", "period": 60,
                        "metrics": [[namespace, "Time", "Camera_name", "ALL",
                                     "Operation", "FrameQuartzLag"]],
                        "annotations": {"horizontal": [{"value": 15000,
                                                        "label": "Alarm Threshold (15s)"}]}}},
        {"type": "metric", "x": 0, "y": 6, "width": 24, "height": 6,
         "properties": {"title": "Latency Breakdown: Internal vs External", "region": ctx.region,
                        "view": "timeSeries", "stat": "p90", "period": 60,
                        "metrics": [[namespace, "Time", "Camera_name", "ALL",
                                     "Operation", "InternalPipelineTime"],
                                    [namespace + "/Dependencies", "APILatency", "Service",
                                     "Quartz", "Operation", "ReportPerson", {"yAxis": "right"}]]}},
    ]}
    ctx.on_cleanup(_cleanup(good))
    resp = cw.put_dashboard(DashboardName=good, DashboardBody=json.dumps(body))
    assert resp.get("DashboardValidationMessages", []) == [], (
        f"the valid dashboard drew validation messages: {resp.get('DashboardValidationMessages')!r}"
    )
    got = cw.get_dashboard(DashboardName=good)
    assert got["DashboardName"] == good, f"GetDashboard returned {got.get('DashboardName')!r}"
    assert json.loads(got["DashboardBody"]) == body, (
        f"the dashboard body did not round-trip: {got['DashboardBody']!r}"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two dimensions every Time datum is published under."""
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


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError fn() raises; RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _alarm(cw, name: str):
    """The one MetricAlarm named `name`, or None; paginated because the account may hold many."""
    for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNames=[name], AlarmTypes=["MetricAlarm"]
    ):
        for a in page.get("MetricAlarms", []):
            if a["AlarmName"] == name:
                return a
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
