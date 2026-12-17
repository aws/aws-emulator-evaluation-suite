"""update-health-check-naming-a-missing-alarm-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-health-check-naming-a-missing-alarm-rejected"
GROUP = "alarm-health-check"
SERVICES = ["cloudwatch", "route53"]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateHealthCheck naming a CloudWatch alarm that does not exist is refused and leaves the
    health check's version and copied alarm settings as they were; naming the real alarm succeeds.
    """
    cw = ctx.client("cloudwatch")
    r53 = ctx.client("route53")
    alarm = ctx.unique_name("sim2real-xsvc-hcmiss-")
    missing = ctx.unique_name("sim2real-xsvc-hcnone-")

    cw.put_metric_alarm(
        AlarmName=alarm,
        Namespace="Sim2Real/AlarmBackedHealth",
        MetricName="WorkerErrors",
        Statistic="Sum",
        Period=300,
        EvaluationPeriods=1,
        Threshold=3.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="notBreaching",
        Tags=[{"Key": "sim2real", "Value": alarm}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    real = {"Region": ctx.region, "Name": alarm}
    hc_id = r53.create_health_check(
        CallerReference=alarm,
        HealthCheckConfig={
            "Type": "CLOUDWATCH_METRIC",
            "AlarmIdentifier": real,
            "InsufficientDataHealthStatus": "Healthy",
        },
    )["HealthCheck"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_health_check(HealthCheckId=hc_id),
                             "NoSuchHealthCheck"))
    r53.change_tags_for_resource(
        ResourceType="healthcheck", ResourceId=hc_id,
        AddTags=[{"Key": "sim2real", "Value": alarm}, {"Key": "Name", "Value": alarm}],
    )

    got = _refusal(lambda: r53.update_health_check(
        HealthCheckId=hc_id, HealthCheckVersion=1,
        AlarmIdentifier={"Region": ctx.region, "Name": missing},
    ))
    want = ("InvalidInput",
            f"The specified CloudWatch alarm doesn't exist. Name: {missing}, region: {ctx.region}")
    assert got == want, f"refusal {got!r}, expected {want!r}"

    held = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    assert held["HealthCheckVersion"] == 1, f"version {held['HealthCheckVersion']!r}, expected 1"
    assert held["HealthCheckConfig"]["AlarmIdentifier"] == real, (
        f"alarm identifier after the refusal {held['HealthCheckConfig'].get('AlarmIdentifier')!r}"
    )
    cfg = held["CloudWatchAlarmConfiguration"]
    assert (cfg["Threshold"], cfg["Statistic"], cfg["Period"]) == (3.0, "Sum", 300), (
        f"copied alarm settings after the refusal {cfg!r}"
    )

    # The identical call naming the alarm that exists is accepted.
    updated = r53.update_health_check(
        HealthCheckId=hc_id, HealthCheckVersion=1, AlarmIdentifier=real
    )["HealthCheck"]
    assert updated["HealthCheckVersion"] == 2, (
        f"version after the accepted update {updated['HealthCheckVersion']!r}, expected 2"
    )
    after = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]
    assert after["HealthCheckConfig"]["AlarmIdentifier"] == real, (
        f"alarm identifier after the accepted update {after['HealthCheckConfig']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
