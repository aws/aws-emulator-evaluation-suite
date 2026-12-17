"""update-health-check-with-its-current-alarm-picks-up-changed-alarm-settings."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-health-check-with-its-current-alarm-picks-up-changed-alarm-settings"
GROUP = "health-check"
SERVICES = ["route53"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settings(health_check):
    """The alarm settings a health check holds, as the comparable subset."""
    cfg = health_check["CloudWatchAlarmConfiguration"]
    return {k: cfg[k] for k in ("ComparisonOperator", "Threshold", "EvaluationPeriods", "Period",
                                "Statistic", "MetricName", "Namespace")}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A health check keeps the alarm settings it copied when its CloudWatch alarm changes, until
    UpdateHealthCheck names the same alarm again; then it holds the new settings and a new version.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/health-checks-updating-cloudwatch-alarm-settings.html
    """
    r53 = ctx.client("route53")
    cw = ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-hcalarm-")
    namespace = "Sim2Real/HealthCheckAlarm"
    metric = ctx.unique_name("probe-")
    original = {"ComparisonOperator": "GreaterThanThreshold", "Threshold": 10.0,
                "EvaluationPeriods": 1, "Period": 60, "Statistic": "Average"}
    changed = {"ComparisonOperator": "GreaterThanOrEqualToThreshold", "Threshold": 25.0,
               "EvaluationPeriods": 2, "Period": 300, "Statistic": "Maximum"}

    def put_alarm(spec):
        cw.put_metric_alarm(AlarmName=alarm, Namespace=namespace, MetricName=metric,
                            ActionsEnabled=False, Tags=[{"Key": "sim2real", "Value": CHECK}], **spec)

    put_alarm(original)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    made = r53.create_health_check(
        CallerReference=ctx.unique_name("sim2real-hcalarm-ref-"),
        HealthCheckConfig={"Type": "CLOUDWATCH_METRIC",
                           "AlarmIdentifier": {"Region": ctx.region, "Name": alarm},
                           "InsufficientDataHealthStatus": "Healthy"})
    hc_id = made["HealthCheck"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_health_check(HealthCheckId=hc_id),
                             "NoSuchHealthCheck"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", hc_id), (
        f"CreateHealthCheck must return a UUID health check Id, got {hc_id!r}")
    r53.change_tags_for_resource(ResourceType="healthcheck", ResourceId=hc_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    base = {"MetricName": metric, "Namespace": namespace}
    first = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    assert _settings(first) == {**original, **base}, (
        f"the new health check must copy the alarm's settings {original!r}, got {_settings(first)!r}")

    put_alarm(changed)
    live = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    assert [a["Threshold"] for a in live] == [25.0], (
        f"the alarm itself must now hold threshold 25.0, got {[a['Threshold'] for a in live]!r}")
    kept = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    assert _settings(kept) == {**original, **base}, (
        f"changing the alarm alone must not change the health check's copy; got {_settings(kept)!r}")

    r53.update_health_check(HealthCheckId=hc_id,
                            AlarmIdentifier={"Region": ctx.region, "Name": alarm})
    fresh = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    assert _settings(fresh) == {**changed, **base}, (
        f"after UpdateHealthCheck names the same alarm the health check must hold {changed!r}, "
        f"got {_settings(fresh)!r}")
    assert fresh["HealthCheckVersion"] == first["HealthCheckVersion"] + 1, (
        f"the refresh is an update: version {first['HealthCheckVersion']!r} must become "
        f"{first['HealthCheckVersion'] + 1!r}, got {fresh['HealthCheckVersion']!r}")
    assert fresh["HealthCheckConfig"]["AlarmIdentifier"] == {"Region": ctx.region, "Name": alarm}, (
        f"the alarm identifier must be unchanged, got {fresh['HealthCheckConfig']['AlarmIdentifier']!r}")

    r53.delete_health_check(HealthCheckId=hc_id)
    code, message = _refusal(lambda: r53.get_health_check(HealthCheckId=hc_id))
    assert (code, message) == ("NoSuchHealthCheck", f"A health check with id {hc_id} does not exist."), (
        f"reading the deleted health check gave {(code, message)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
