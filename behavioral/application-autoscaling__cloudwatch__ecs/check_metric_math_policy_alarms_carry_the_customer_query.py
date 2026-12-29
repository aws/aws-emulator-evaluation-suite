"""metric-math-policy-alarms-carry-the-customer-query."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'metric-math-policy-alarms-carry-the-customer-query'
GROUP = 'alarm-driven-scaling'
SERVICES = ['application-autoscaling', 'cloudwatch', 'ecs']

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DIMENSION = "ecs:service:DesiredCount"
_QUEUE_NS = "Sim2RealProbe/WorkQueue"
_QUEUE_METRIC = "QueuedItems"
_RATIO = "queued / 3"
_CREATED_BY = re.compile(r":createdBy/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, budget_s: float):
    """Re-read until ``done`` holds or ``budget_s`` passes, backing off from 0.5 s to 2 s."""
    deadline = time.monotonic() + budget_s
    delay = 0.5
    while True:
        value = read()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _retire_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and poll until ECS reports it INACTIVE, so its cluster can go."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    found = _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda rows: not rows or rows[0]["status"] == "INACTIVE",
        180.0,
    )
    if found and found[0]["status"] != "INACTIVE":
        raise AssertionError(f"service {service!r} never reached INACTIVE after its delete")


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _alarms_named(cw, names: list[str]) -> list[dict]:
    return cw.describe_alarms(AlarmNames=names, AlarmTypes=["MetricAlarm"])["MetricAlarms"]


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A target tracking policy built on a metric math query gets CloudWatch alarms that evaluate
    that query (its metric, statistic and expression) and act on the policy; deleting the policy
    deletes them.
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-behav-mmq-cl-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-behav-mmq-td-")
    taskdef = ecs.register_task_definition(
        family=family,
        networkMode="bridge",
        requiresCompatibilities=["EC2"],
        containerDefinitions=[
            {"name": "idle", "image": _IMAGE, "memory": 128, "essential": True, "command": ["sleep", "60"]}
        ],
        tags=label,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=taskdef: _retire_task_definition(ecs, a))

    service = ctx.unique_name("sim2real-behav-mmq-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=taskdef, desiredCount=0,
        launchType="EC2", tags=label,
    )
    ctx.on_cleanup(lambda c=cluster, s=service: _retire_service(ecs, c, s))

    resource_id = f"service/{cluster}/{service}"
    target = {"ServiceNamespace": "ecs", "ResourceId": resource_id, "ScalableDimension": _DIMENSION}
    aas.register_scalable_target(MinCapacity=0, MaxCapacity=1, **target)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(**target), "ObjectNotFoundException"))

    policy = ctx.unique_name("sim2real-behav-mmq-pol-")
    queue_metric = {
        "Namespace": _QUEUE_NS,
        "MetricName": _QUEUE_METRIC,
        "Dimensions": [{"Name": "Service", "Value": service}],
    }
    put = aas.put_scaling_policy(
        PolicyName=policy,
        PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 20.0,
            "CustomizedMetricSpecification": {
                "Metrics": [
                    {"Id": "queued", "ReturnData": False,
                     "MetricStat": {"Metric": queue_metric, "Stat": "Sum"}},
                    {"Id": "ratio", "ReturnData": True, "Expression": _RATIO, "Label": "items per task"},
                ]
            },
        },
        **target,
    )
    ctx.on_cleanup(_teardown(
        lambda p=policy: aas.delete_scaling_policy(PolicyName=p, **target), "ObjectNotFoundException"
    ))
    policy_arn = put["PolicyARN"]
    arn_form = re.compile(
        re.escape(f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:scalingPolicy:")
        + r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        + re.escape(f":resource/ecs/{resource_id}:policyName/{policy}")
    )
    assert arn_form.fullmatch(policy_arn), (
        f"PutScalingPolicy returned a PolicyARN of {len(policy_arn)} characters, not"
        " arn:aws:autoscaling:<region>:<account>:scalingPolicy:<uuid>:resource/ecs/<resource>:policyName/<policy>"
    )
    described = aas.describe_scaling_policies(PolicyNames=[policy], **target)["ScalingPolicies"]
    assert [p.get("PolicyARN") for p in described] == [policy_arn], (
        f"DescribeScalingPolicies lists {len(described)} policy row(s), not one carrying the returned PolicyARN"
    )
    names = sorted(a["AlarmName"] for a in put["Alarms"])
    assert len(names) == 2, f"the policy was created with {len(names)} alarm(s), expected a high and a low one"
    prefix = f"TargetTracking-{resource_id}-"
    assert all(n.startswith(prefix) for n in names), (
        f"{sum(not n.startswith(prefix) for n in names)} alarm name(s) do not start with the target's prefix"
    )

    alarms = _alarms_named(cw, names)
    assert sorted(a["AlarmName"] for a in alarms) == names, (
        f"CloudWatch holds {len(alarms)} of the policy's {len(names)} alarms"
    )
    for alarm in alarms:
        assert alarm.get("MetricName") is None, (
            f"a metric math alarm carries a single MetricName {alarm.get('MetricName')!r}"
        )
        actions = alarm["AlarmActions"]
        # The alarm acts on the policy ARN with a createdBy/<uuid> qualifier appended.
        assert len(actions) == 1 and _CREATED_BY.fullmatch(actions[0][len(policy_arn):]) and (
            actions[0].startswith(policy_arn)
        ), f"alarm actions are {len(actions)} ARN(s), not the policy's ARN qualified by createdBy/<uuid>"
        queries = {q["Id"]: q for q in alarm["Metrics"]}
        assert sorted(queries) == ["queued", "ratio"], f"alarm queries are {sorted(queries)!r}"
        ratio = queries["ratio"]
        assert (ratio.get("Expression"), ratio.get("ReturnData")) == (_RATIO, True), (
            f"the expression query reads {ratio.get('Expression')!r} with ReturnData {ratio.get('ReturnData')!r}"
        )
        stat = queries["queued"].get("MetricStat") or {}
        assert queries["queued"].get("ReturnData") is False, (
            f"the metric query has ReturnData {queries['queued'].get('ReturnData')!r}, expected False"
        )
        assert stat.get("Metric") == queue_metric and stat.get("Stat") == "Sum", (
            f"the metric query reads {stat.get('Metric')!r} with statistic {stat.get('Stat')!r}"
        )

    aas.delete_scaling_policy(PolicyName=policy, **target)
    remaining = _poll(lambda: _alarms_named(cw, names), lambda rows: not rows, 60.0)
    assert remaining == [], f"{len(remaining)} of the policy's alarms remain after the policy was deleted"
    listed = aas.describe_scaling_policies(PolicyNames=[policy], **target)["ScalingPolicies"]
    assert listed == [], f"the deleted policy still lists {len(listed)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
