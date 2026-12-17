"""alarm-already-in-alarm-at-rollout-start-is-ignored."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-already-in-alarm-at-rollout-start-is-ignored"
GROUP = "deployment-alarms"
SERVICES = ["cloudwatch", "ecs"]

# AWS-published base image, pinned by digest; a zero-task service never pulls it.
_IMAGE = ("public.ecr.aws/lambda/python:3.12"
          "@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7")
_NAMESPACE = "EcsRollout/PreAlarmed"
_DONE = {"SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"}


def _wait_for(read, ok, budget_s: float, what: str):
    """Re-read until ``ok(value)``; a timeout raises with ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {budget_s:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)  # backs off so a long rollout stays under 100 calls


def _deployments_of(ecs, cluster: str, service: str) -> list[dict]:
    """The service's ServiceDeployment records in creation order."""
    arns: list[str] = []
    token = None
    while True:
        kw = {"cluster": cluster, "service": service}
        if token:
            kw["nextToken"] = token
        page = ecs.list_service_deployments(**kw)
        arns.extend(d["serviceDeploymentArn"] for d in page.get("serviceDeployments", []))
        token = page.get("nextToken")
        if not token:
            break
    if not arns:
        return []
    records = ecs.describe_service_deployments(serviceDeploymentArns=arns)["serviceDeployments"]
    return sorted(records, key=lambda r: r["createdAt"])


def _state(cw, alarm: str) -> str:
    found = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    return found[0]["StateValue"] if found else "MISSING"


def _running_revision(ecs, cluster: str, service: str) -> str:
    resp = ecs.describe_services(cluster=cluster, services=[service])
    assert not resp.get("failures"), f"DescribeServices failed: {resp['failures']!r}"
    return resp["services"][0]["taskDefinition"]


def _drop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return
        raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_cluster(ecs, cluster: str) -> None:
    failures = ecs.delete_cluster(cluster=cluster).get("failures") or []
    if failures:
        raise AssertionError(f"DeleteCluster failed: {failures!r}")


def _drop_revisions(ecs, arns: list[str]) -> None:
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    if arns:
        failures = ecs.delete_task_definitions(taskDefinitions=arns).get("failures") or []
        if failures:
            raise AssertionError(f"DeleteTaskDefinitions failed: {failures!r}")


def _guard(ctx, cw, label: str, missing: str) -> tuple[str, str]:
    """A 60 s Maximum > 0.5 alarm on its own metric; ``missing`` decides its no-data state."""
    metric = ctx.unique_name(f"ecs-alarm-pre-{label}-m-")
    alarm = ctx.unique_name(f"ecs-alarm-pre-{label}-")
    cw.put_metric_alarm(
        AlarmName=alarm, AlarmDescription=CHECK, Namespace=_NAMESPACE,
        MetricName=metric, Statistic="Maximum", Period=60, EvaluationPeriods=1,
        DatapointsToAlarm=1, Threshold=0.5, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData=missing, Tags=[{"Key": "check", "Value": CHECK}])
    ctx.on_cleanup(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]))
    return metric, alarm


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-alarm-failure.html
@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """ECS ignores a deployment alarm that is already in ALARM when a rollout starts: that rollout
    completes on the new revision, while a twin whose alarm goes to ALARM mid-rollout rolls back.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-alarm-failure.html
    """
    ecs = ctx.client("ecs")
    cw = ctx.client("cloudwatch")

    cluster = ctx.unique_name("ecs-alarm-pre-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "check", "value": CHECK}])
    ctx.on_cleanup(lambda c=cluster: _drop_cluster(ecs, c))

    family = ctx.unique_name("ecs-alarm-pre-td-")
    revs: list[str] = []
    ctx.on_cleanup(lambda r=revs: _drop_revisions(ecs, r))
    for label in ("one", "two"):
        revs.append(ecs.register_task_definition(
            family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
            containerDefinitions=[{"name": "main", "image": _IMAGE, "memory": 128,
                                   "essential": True, "command": ["echo", label]}],
            tags=[{"key": "check", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"])
    rev_one, rev_two = revs

    # No data treated as breaching holds the subject's alarm in ALARM from its first evaluation.
    _, pre_alarm = _guard(ctx, cw, "subject", "breaching")
    twin_metric, twin_alarm = _guard(ctx, cw, "twin", "notBreaching")
    _wait_for(lambda: (_state(cw, pre_alarm), _state(cw, twin_alarm)),
              lambda st: st == ("ALARM", "OK"), 300.0, "subject ALARM and twin OK")

    subject = ctx.unique_name("ecs-alarm-pre-subj-")
    twin = ctx.unique_name("ecs-alarm-pre-twin-")
    for name, alarm in ((subject, pre_alarm), (twin, twin_alarm)):
        ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=rev_one, desiredCount=0,
            launchType="EC2", tags=[{"key": "check", "value": CHECK}],
            deploymentConfiguration={"alarms": {"alarmNames": [alarm], "enable": True,
                                                "rollback": True}})
        ctx.on_cleanup(lambda c=cluster, s=name: _drop_service(ecs, c, s))

    for name in (subject, twin):
        first = _wait_for(lambda n=name: _deployments_of(ecs, cluster, n),
                          lambda ds: len(ds) == 1 and ds[0]["status"] in _DONE, 900.0,
                          "finished initial deployment")[0]
        assert first["status"] == "SUCCESSFUL", (
            f"an initial deployment ended {first['status']!r}: {first.get('statusReason')!r}")

    for name in (subject, twin):
        ecs.update_service(cluster=cluster, service=name, taskDefinition=rev_two)

    last_put = [float("-inf")]  # at most one datapoint per 20 s, under 30 puts in all

    def _both_rollouts():
        if time.monotonic() - last_put[0] >= 20.0:
            cw.put_metric_data(Namespace=_NAMESPACE,
                               MetricData=[{"MetricName": twin_metric, "Value": 1.0, "Unit": "Count"}])
            last_put[0] = time.monotonic()
        return {n: _deployments_of(ecs, cluster, n) for n in (subject, twin)}

    final = _wait_for(_both_rollouts,
                      lambda m: all(len(ds) >= 2 and ds[-1]["status"] in _DONE for ds in m.values()),
                      560.0, "both second deployments finished")

    pre = final[subject][-1]
    assert len(final[subject]) == 2 and pre["status"] == "SUCCESSFUL", (
        f"the rollout started under an ALARM alarm ended "
        f"{[d['status'] for d in final[subject]]!r}; expected the second one SUCCESSFUL")
    assert not (pre.get("alarms") or {}).get("triggeredAlarmNames") and not pre.get("rollback"), (
        f"the ignored alarm still acted on the rollout: alarms {pre.get('alarms')!r}, "
        f"rollback {pre.get('rollback')!r}")
    assert _running_revision(ecs, cluster, subject) == rev_two, (
        "the service whose alarm was ALARM at rollout start did not stay on the new revision")
    assert _state(cw, pre_alarm) == "ALARM", "the subject's alarm left ALARM during the rollout"

    control = final[twin][-1]
    assert control["status"] == "ROLLBACK_SUCCESSFUL", (
        f"the twin whose alarm went to ALARM mid-rollout ended {control['status']!r}")
    assert (control.get("alarms") or {}).get("triggeredAlarmNames") == [twin_alarm], (
        f"the twin's monitor reads {control.get('alarms')!r}; expected its alarm triggered")
    assert _running_revision(ecs, cluster, twin) == rev_one, (
        "the twin did not roll back to the first revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
