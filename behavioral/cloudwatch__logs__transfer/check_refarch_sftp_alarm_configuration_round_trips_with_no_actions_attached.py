"""refarch-sftp-alarm-configuration-round-trips-with-no-actions-attached."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-sftp-alarm-configuration-round-trips-with-no-actions-attached"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A fully-declared alarm's config round-trips, and its unset action lists come back as `[]`,
    not omitted — the only way a caller can tell "no one is notified" from "disabled" (`ActionsEnabled`
    stays `True`) or from having no metric dimensions at all (`Dimensions` is `[]`, not absent).
    """
    namespace = _namespace(ctx)
    name = _make_alarm(ctx, namespace, EvaluationPeriods=5, Period=300)
    got = _alarm(ctx, name)

    for field, want in (("MetricName", "SftpErrors"), ("Namespace", namespace),
                        ("Statistic", "Sum"), ("Period", 300), ("EvaluationPeriods", 5),
                        ("Threshold", 1.0),
                        ("ComparisonOperator", "GreaterThanOrEqualToThreshold"),
                        ("TreatMissingData", "notBreaching")):
        assert got.get(field) == want, (
            f"the alarm reports {field}={got.get(field)!r}, not the declared {want!r}"
        )
    assert got["AlarmActions"] == [], (
        f"AlarmActions came back {got['AlarmActions']!r}; an alarm created without actions must "
        f"report an empty list, because that is the only way a caller can establish that a firing "
        f"alarm would notify nobody"
    )
    assert got["OKActions"] == [] and got["InsufficientDataActions"] == [], (
        f"the other two action lists are {got['OKActions']!r} / "
        f"{got['InsufficientDataActions']!r}, expected both empty"
    )
    assert got["ActionsEnabled"] is True, (
        f"ActionsEnabled came back {got['ActionsEnabled']!r}; the documented default is True, and "
        f"an alarm with no actions is NOT the same state as one whose actions are disabled"
    )
    assert got["Dimensions"] == [], (
        f"Dimensions came back {got['Dimensions']!r}; an alarm declared with no Dimensions has "
        f"none, and the key must still be present as an empty list"
    )

def _namespace(ctx) -> str:
    """A tokenised metric namespace.

    SftpErrors is published into the literal namespace `SFTP/Transfer`. The METRIC
    NAME is the part the derivation depends on and is kept verbatim; the namespace is tokenised
    because it is account-and-region scoped shared state, and two runs publishing into one
    namespace would read each other's datapoints as their own.
    """
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _make_alarm(ctx, namespace: str, **overrides) -> str:
    """The alarm: Sum of SftpErrors >= 1 over one period, with NO actions attached."""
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
        "Tags": [{"Key": "sim2real:managed", "Value": "true"}],
    }
    params.update(overrides)
    cw.put_metric_alarm(**params)
    ctx.on_cleanup(lambda: _drop_alarm(ctx, name))
    return name

def _drop_alarm(ctx, name: str) -> None:
    ctx.client("cloudwatch").delete_alarms(AlarmNames=[name])

def _alarm(ctx, name: str) -> dict:
    """The one alarm, read through the paginator: the account is shared and page one is not the answer."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
