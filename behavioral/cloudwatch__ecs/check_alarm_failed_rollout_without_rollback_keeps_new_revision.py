"""alarm-failed-rollout-without-rollback-keeps-new-revision."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-failed-rollout-without-rollback-keeps-new-revision"
GROUP = "deployment-alarms"
SERVICES = ["cloudwatch", "ecs"]

# AWS-published base image, pinned by digest; a zero-task service never pulls it.
_IMAGE = ("public.ecr.aws/lambda/python:3.12"
          "@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7")
_NAMESPACE = "EcsRollout/Guard"
_FINISHED = {"SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"}


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f} s waiting for {what}; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)  # backs off so a long rollout stays under 100 calls


def _service(ecs, cluster: str, name: str) -> dict:
    resp = ecs.describe_services(cluster=cluster, services=[name])
    assert not resp.get("failures"), f"DescribeServices failed for the service: {resp['failures']!r}"
    return resp["services"][0]


def _rollouts(ecs, cluster: str, name: str) -> list[dict]:
    """Every service deployment of the service, oldest first."""
    arns: list[str] = []
    kwargs = {"cluster": cluster, "service": name}
    while True:
        page = ecs.list_service_deployments(**kwargs)
        arns += [d["serviceDeploymentArn"] for d in page.get("serviceDeployments", [])]
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    if not arns:
        return []
    found = ecs.describe_service_deployments(serviceDeploymentArns=arns)["serviceDeployments"]
    return sorted(found, key=lambda d: d["createdAt"])


def _alarm_state(cw, name: str) -> str:
    alarms = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    return alarms[0]["StateValue"] if alarms else "ABSENT"


def _retire_service(ecs, cluster: str, name: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return
        raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[name], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _retire_cluster(ecs, cluster: str) -> None:
    failures = ecs.delete_cluster(cluster=cluster).get("failures") or []
    if failures:
        raise AssertionError(f"DeleteCluster failed: {failures!r}")


def _retire_revisions(ecs, arns: list[str]) -> None:
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    if arns:
        failures = ecs.delete_task_definitions(taskDefinitions=arns).get("failures") or []
        if failures:
            raise AssertionError(f"DeleteTaskDefinitions failed: {failures!r}")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-alarm-failure.html
@tags("axis:rejection", "cap:c4", "concern:metrics", "concern:negative-classes", "plane:control",
      "timing:real-time")
def run(ctx) -> None:
    """With deployment alarms enabled and rollback false, an alarm going to ALARM mid-rollout fails
    the deployment but leaves the service on the new revision, with no rollback deployment started.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentAlarms.html
    """
    ecs = ctx.client("ecs")
    cw = ctx.client("cloudwatch")

    cluster = ctx.unique_name("ecs-norb-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "check", "value": CHECK}])
    ctx.on_cleanup(lambda c=cluster: _retire_cluster(ecs, c))

    family = ctx.unique_name("ecs-norb-td-")
    revisions: list[str] = []
    ctx.on_cleanup(lambda r=revisions: _retire_revisions(ecs, r))
    for label in ("first", "second"):
        revisions.append(ecs.register_task_definition(
            family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
            containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128,
                                   "essential": True, "command": ["echo", label]}],
            tags=[{"key": "check", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"])
    first_rev, second_rev = revisions

    metric = ctx.unique_name("ecs-norb-m-")
    alarm = ctx.unique_name("ecs-norb-alarm-")
    cw.put_metric_alarm(
        AlarmName=alarm, AlarmDescription=CHECK, Namespace=_NAMESPACE,
        MetricName=metric, Statistic="Maximum", Period=60, EvaluationPeriods=1,
        DatapointsToAlarm=1, Threshold=0.5, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching", Tags=[{"Key": "check", "Value": CHECK}])
    ctx.on_cleanup(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]))
    _until(lambda: _alarm_state(cw, alarm), lambda s: s == "OK", 300.0,
           "the guard alarm to evaluate OK with no data")

    service = ctx.unique_name("ecs-norb-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=first_rev, desiredCount=0,
        launchType="EC2", tags=[{"key": "check", "value": CHECK}],
        deploymentConfiguration={"alarms": {"alarmNames": [alarm], "enable": True,
                                            "rollback": False}})
    ctx.on_cleanup(lambda c=cluster, s=service: _retire_service(ecs, c, s))

    initial = _until(lambda: _rollouts(ecs, cluster, service),
                     lambda ds: len(ds) == 1 and ds[0]["status"] in _FINISHED, 900.0,
                     "the initial deployment to finish")[0]
    assert initial["status"] == "SUCCESSFUL", (
        f"the initial deployment under an OK alarm ended {initial['status']!r}")
    assert (initial.get("alarms") or {}).get("status") == "MONITORING_COMPLETE", (
        f"the initial deployment's alarm monitor is {initial.get('alarms')!r}")

    ecs.update_service(cluster=cluster, service=service, taskDefinition=second_rev)

    # Datapoints above the threshold keep the alarm breaching while ECS watches the rollout.
    last_put = [float("-inf")]  # at most one datapoint per 20 s, under 30 puts in all

    def _second_rollout():
        if time.monotonic() - last_put[0] >= 20.0:
            cw.put_metric_data(Namespace=_NAMESPACE,
                               MetricData=[{"MetricName": metric, "Value": 1.0, "Unit": "Count"}])
            last_put[0] = time.monotonic()
        return _rollouts(ecs, cluster, service)

    rollouts = _until(_second_rollout,
                      lambda ds: len(ds) >= 2 and ds[-1]["status"] in _FINISHED, 560.0,
                      "the second deployment to finish")
    assert len(rollouts) == 2, (
        f"expected the initial and the alarmed deployment only, got statuses "
        f"{[d['status'] for d in rollouts]!r}")
    failed = rollouts[-1]
    assert failed["status"] == "STOPPED", (
        f"the alarmed deployment without rollback ended {failed['status']!r}, expected STOPPED")
    monitor = failed.get("alarms") or {}
    assert monitor.get("status") == "TRIGGERED" and monitor.get("triggeredAlarmNames") == [alarm], (
        f"the alarmed deployment's monitor reads {monitor!r}; expected TRIGGERED by the guard alarm")
    assert not failed.get("rollback"), (
        f"rollback was false yet the deployment carries a rollback record {failed['rollback']!r}")

    svc = _service(ecs, cluster, service)
    assert svc["taskDefinition"] == second_rev, (
        "the service left the new revision although rollback was false: it runs revision "
        f"{svc['taskDefinition'].rsplit(':', 1)[-1]!r}")
    primary = [d for d in svc["deployments"] if d["status"] == "PRIMARY"]
    assert [(d["taskDefinition"], d.get("rolloutState")) for d in primary] == [(second_rev, "FAILED")], (
        f"the primary deployment reads {[(d['taskDefinition'], d.get('rolloutState')) for d in primary]!r}")

    history = cw.describe_alarm_history(AlarmName=alarm, HistoryItemType="StateUpdate",
                                        MaxRecords=50)["AlarmHistoryItems"]
    assert any(h["HistorySummary"].endswith("to ALARM") for h in history), (
        f"CloudWatch records no transition to ALARM: {[h['HistorySummary'] for h in history]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
