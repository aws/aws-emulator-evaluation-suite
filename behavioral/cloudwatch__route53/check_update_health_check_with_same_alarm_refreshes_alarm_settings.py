"""update-health-check-with-same-alarm-refreshes-alarm-settings."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-health-check-with-same-alarm-refreshes-alarm-settings"
GROUP = "alarm-health-check"
SERVICES = ["cloudwatch", "route53"]

_NAMESPACE = "Sim2Real/AlarmBackedHealth"
_METRIC = "QueueBacklog"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_alarm(cw, name: str, threshold: float, periods: int, operator: str) -> None:
    cw.put_metric_alarm(
        AlarmName=name,
        Namespace=_NAMESPACE,
        MetricName=_METRIC,
        Dimensions=[{"Name": "Pipeline", "Value": name}],
        Statistic="Average",
        Period=60,
        EvaluationPeriods=periods,
        Threshold=threshold,
        ComparisonOperator=operator,
        TreatMissingData="notBreaching",
        Tags=[{"Key": "sim2real", "Value": name}],
    )


def _alarm_settings(cfg: dict) -> tuple:
    """The alarm fields a health check copies from CloudWatch."""
    return (cfg.get("Threshold"), cfg.get("EvaluationPeriods"), cfg.get("ComparisonOperator"),
            cfg.get("Period"), cfg.get("Statistic"), cfg.get("Namespace"), cfg.get("MetricName"))


def _wait_alarm_threshold(cw, name: str, threshold: float, budget_s: float = 60.0) -> dict:
    """Poll DescribeAlarms until the alarm reports ``threshold``; return the alarm."""
    deadline = time.monotonic() + budget_s
    while True:
        alarms = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
        if alarms and alarms[0]["Threshold"] == threshold:
            return alarms[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"alarm never reported threshold {threshold}: {alarms!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A health check keeps the alarm settings it copied until UpdateHealthCheck names the alarm
    again; that update copies CloudWatch's current threshold, periods and operator.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/health-checks-updating-cloudwatch-alarm-settings.html
    """
    cw = ctx.client("cloudwatch")
    r53 = ctx.client("route53")
    alarm = ctx.unique_name("sim2real-xsvc-hcalarm-")

    _put_alarm(cw, alarm, 10.0, 1, "GreaterThanThreshold")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    ident = {"Region": ctx.region, "Name": alarm}
    created = r53.create_health_check(
        CallerReference=alarm,
        HealthCheckConfig={
            "Type": "CLOUDWATCH_METRIC",
            "AlarmIdentifier": ident,
            "InsufficientDataHealthStatus": "LastKnownStatus",
        },
    )["HealthCheck"]
    hc_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_health_check(HealthCheckId=hc_id),
                             "NoSuchHealthCheck"))
    r53.change_tags_for_resource(
        ResourceType="healthcheck", ResourceId=hc_id,
        AddTags=[{"Key": "sim2real", "Value": alarm}, {"Key": "Name", "Value": alarm}],
    )

    first = (10.0, 1, "GreaterThanThreshold", 60, "Average", _NAMESPACE, _METRIC)
    got = _alarm_settings(created["CloudWatchAlarmConfiguration"])
    assert got == first, f"CreateHealthCheck copied {got!r}, expected {first!r}"

    # Change the alarm itself; the health check holds the copy it took at create.
    _put_alarm(cw, alarm, 25.0, 2, "GreaterThanOrEqualToThreshold")
    _wait_alarm_threshold(cw, alarm, 25.0)
    held = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    got = _alarm_settings(held["CloudWatchAlarmConfiguration"])
    assert got == first, f"after the alarm changed the health check reads {got!r}, expected {first!r}"
    assert held["HealthCheckVersion"] == 1, f"version {held['HealthCheckVersion']!r}, expected 1"

    updated = r53.update_health_check(
        HealthCheckId=hc_id, HealthCheckVersion=1, AlarmIdentifier=ident
    )["HealthCheck"]
    second = (25.0, 2, "GreaterThanOrEqualToThreshold", 60, "Average", _NAMESPACE, _METRIC)
    got = _alarm_settings(updated["CloudWatchAlarmConfiguration"])
    assert got == second, f"UpdateHealthCheck returned {got!r}, expected {second!r}"

    after = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    got = _alarm_settings(after["CloudWatchAlarmConfiguration"])
    assert got == second, f"GetHealthCheck after the update reads {got!r}, expected {second!r}"
    assert after["HealthCheckVersion"] == 2, f"version {after['HealthCheckVersion']!r}, expected 2"
    assert after["HealthCheckConfig"]["AlarmIdentifier"] == ident, (
        f"alarm identifier {after['HealthCheckConfig'].get('AlarmIdentifier')!r}, expected {ident!r}"
    )
    dims = after["CloudWatchAlarmConfiguration"].get("Dimensions")
    assert dims == [{"Name": "Pipeline", "Value": alarm}], f"dimensions {dims!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
