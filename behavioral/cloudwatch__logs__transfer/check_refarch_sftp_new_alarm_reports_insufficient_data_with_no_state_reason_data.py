"""refarch-sftp-new-alarm-reports-insufficient-data-with-no-state-reason-data."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-sftp-new-alarm-reports-insufficient-data-with-no-state-reason-data"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A freshly created alarm over a metric with no datapoints is INSUFFICIENT_DATA, not OK, and
    carries no StateReasonData — both omissions proving the evaluator has not run yet, rather than
    having run and found the metric healthy.
    """
    name = _make_alarm(ctx, _namespace(ctx))
    got = _alarm(ctx, name)
    assert got["StateValue"] == "INSUFFICIENT_DATA", (
        f"a new alarm over an empty metric reports {got['StateValue']!r}; real AWS reports "
        f"INSUFFICIENT_DATA, which is the state the SFTP alarm is stuck in and the reason it "
        f"never fires"
    )
    assert got["StateReason"] == "Unchecked: Initial alarm creation", (
        f"the initial StateReason is {got['StateReason']!r}; real AWS says exactly 'Unchecked: "
        f"Initial alarm creation', which is what distinguishes 'never evaluated' from 'evaluated "
        f"and found healthy'"
    )
    assert "StateReasonData" not in got, (
        f"a never-evaluated alarm carries StateReasonData={got['StateReasonData']!r}; the key must "
        f"be absent, because that document is the evaluator's record of the datapoints it read and "
        f"there are none"
    )
    assert got["StateTransitionedTimestamp"] == got["StateUpdatedTimestamp"], (
        f"a never-evaluated alarm has had no transition independent of its creation: "
        f"StateTransitionedTimestamp={got['StateTransitionedTimestamp']!r} must equal "
        f"StateUpdatedTimestamp={got['StateUpdatedTimestamp']!r}"
    )

def _namespace(ctx) -> str:
    """A metric namespace unique to this run, so a concurrent run's datapoints are never confused for ours."""
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _make_alarm(ctx, namespace: str, **overrides) -> str:
    """An alarm over SftpErrors >= 1 per period, with NO actions attached."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-refarch-sftp-alarm-")
    params = {
        "AlarmName": name,
        "AlarmDescription": "Alarm when SFTP transfer errors exceed threshold",
        "MetricName": "SftpErrors",
        "Namespace": namespace,
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 1.0,
        "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "TreatMissingData": "notBreaching",
        "Tags": [{"Key": "sim2real-check", "Value": CHECK}],
    }
    params.update(overrides)
    cw.put_metric_alarm(**params)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    return name

def _alarm(ctx, name: str) -> dict:
    """The one alarm, read through the paginator: the account may already hold other alarms."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
