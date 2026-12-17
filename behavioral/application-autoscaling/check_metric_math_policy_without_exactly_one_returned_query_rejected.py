"""metric-math-policy-without-exactly-one-returned-query-rejected."""
from __future__ import annotations

import copy
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-policy-without-exactly-one-returned-query-rejected"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG_ECS = [{"key": "sim2real", "value": CHECK}]
_POLICY_ARN = re.compile(
    r"^arn:aws[a-z-]*:autoscaling:[a-z0-9-]+:\d{12}:scalingPolicy:[0-9a-f-]{36}:"
    r"resource/ecs/(?P<rid>[^:]+):policyName/(?P<name>.+)$"
)
_ALARM_ARN = re.compile(r"^arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:alarm:(?P<name>.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"the request was accepted instead of refused: {result!r}")


def _wait(probe, done, *, ctx, cap_s: float, what: str):
    """Poll ``probe`` until ``done`` holds, within the check's remaining time; raises on timeout."""
    deadline = time.monotonic() + max(10.0, min(cap_s, (ctx.time_left() or 900.0) - 30.0))
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed in time; last read {seen!r}")
        time.sleep(2)


def _delete_cluster(ecs, cluster: str) -> None:
    """DeleteCluster refuses while its deleted service drains; wait that out, bounded."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "ClusterContainsServicesException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _delete_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException"):
            raise


def _delete_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions reported {failures!r}")


def _policies(aas, resource_id: str) -> list[dict]:
    out: list[dict] = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM):
        out.extend(page["ScalingPolicies"])
    return out


def _alarms(cw, names: list[str]) -> list[dict]:
    out: list[dict] = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmNames=names):
        out.extend(page["MetricAlarms"])
    return out


def _alarms_with_prefix(cw, prefix: str) -> list[dict]:
    out: list[dict] = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmNamePrefix=prefix):
        out.extend(page["MetricAlarms"])
    return out


def _delete_policy(aas, resource_id: str, name: str) -> None:
    aas.delete_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                              ScalableDimension=_DIM, PolicyName=name)


def _stat(query_id: str, metric: str, cluster: str, service: str, label: str) -> dict:
    return {
        "Id": query_id,
        "Label": label,
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/ECS",
                "MetricName": metric,
                "Dimensions": [{"Name": "ClusterName", "Value": cluster},
                               {"Name": "ServiceName", "Value": service}],
            },
            "Stat": "Average",
        },
        "ReturnData": False,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A metric-math target-tracking policy needs exactly one query with ReturnData true: none or two
    is refused and stores nothing, while two MetricStat queries feeding one returned expression are
    stored as sent and drive both alarms."""
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")

    cluster = ctx.unique_name("sim2real-mm-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG_ECS)
    ctx.on_cleanup(lambda: _delete_cluster(ecs, cluster))
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-mm-td-"), requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{"name": "main", "image": _IMAGE, "memory": 32, "essential": True}],
        tags=_TAG_ECS)["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _delete_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-mm-svc-")
    # No container instance joins the cluster and the desired count is 0, so no task is placed.
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                       desiredCount=0, launchType="EC2", tags=_TAG_ECS)
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=3)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    metrics = [
        _stat("m1", "CPUUtilization", cluster, service, "service CPU"),
        _stat("m2", "MemoryUtilization", cluster, service, "service memory"),
        {"Id": "e1", "Label": "CPU per unit of memory", "Expression": "m1/m2",
         "ReturnData": True},
    ]
    config = {"TargetValue": 1.5, "CustomizedMetricSpecification": {"Metrics": metrics}}

    def put(name: str, cfg: dict) -> dict:
        return aas.put_scaling_policy(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyName=name, PolicyType="TargetTrackingScaling",
            TargetTrackingScalingPolicyConfiguration=cfg)

    control = ctx.unique_name("sim2real-mm-ok-")
    created = put(control, config)
    ctx.on_cleanup(_teardown(lambda: _delete_policy(aas, resource_id, control),
                             "ObjectNotFoundException"))
    status = created["ResponseMetadata"]["HTTPStatusCode"]
    match = _POLICY_ARN.match(created["PolicyARN"])
    assert status == 200 and match, (
        f"PutScalingPolicy answered HTTP {status} with a PolicyARN "
        f"{'of the documented form' if match else 'not of the scalingPolicy form'}")
    assert (match["rid"], match["name"]) == (resource_id, control), (
        "the PolicyARN names "
        f"{'this' if match['rid'] == resource_id else 'another'} resource and "
        f"{'this' if match['name'] == control else 'another'} policy name")
    alarm_names = sorted(a["AlarmName"] for a in created["Alarms"])
    shaped = [_ALARM_ARN.match(a["AlarmARN"]) for a in created["Alarms"]]
    assert len(alarm_names) == 2 and all(
        m and m["name"] == a["AlarmName"] for m, a in zip(shaped, created["Alarms"])), (
        f"PutScalingPolicy returned {len(alarm_names)} alarm(s); each AlarmARN must be a "
        "CloudWatch alarm ARN ending in its AlarmName")

    stored = _policies(aas, resource_id)
    assert [p["PolicyName"] for p in stored] == [control], (
        f"{len(stored)} polic(ies) described for the service, expected only the control")
    got = stored[0]["TargetTrackingScalingPolicyConfiguration"]
    spec = got["CustomizedMetricSpecification"]
    assert spec.get("Metrics") == metrics, f"the Metrics read back as {spec.get('Metrics')!r}"
    single = {k: v for k, v in spec.items() if k != "Metrics" and v}
    assert single == {}, f"single-metric fields read back populated: {single!r}"
    assert got["TargetValue"] == 1.5, f"TargetValue read back as {got['TargetValue']!r}"

    # Each alarm the policy owns evaluates the same queries, each given the 60-second period.
    expected_queries = copy.deepcopy(metrics)
    for query in expected_queries:
        (query["MetricStat"] if "MetricStat" in query else query)["Period"] = 60
    alarms = {("High" if "-AlarmHigh-" in a["AlarmName"] else "Low"): a
              for a in _alarms(cw, alarm_names)}
    assert sorted(alarms) == ["High", "Low"], f"the policy's alarms read as {sorted(alarms)!r}"
    for kind, operator, threshold, periods in (("High", "GreaterThanThreshold", 1.5, 3),
                                               ("Low", "LessThanThreshold", 1.35, 15)):
        alarm = alarms[kind]
        assert alarm.get("Metrics") == expected_queries, (
            f"the {kind} alarm evaluates {alarm.get('Metrics')!r}")
        shape = (alarm["ComparisonOperator"], round(alarm["Threshold"], 6),
                 alarm["EvaluationPeriods"])
        assert shape == (operator, threshold, periods), f"the {kind} alarm is {shape!r}"
        actions = alarm["AlarmActions"]
        assert len(actions) == 1 and actions[0].startswith(created["PolicyARN"] + ":createdBy/"), (
            f"the {kind} alarm has {len(actions)} action(s), not one on the policy")

    refused = ctx.unique_name("sim2real-mm-no-")
    # Registered before the attempts: a target that wrongly accepts one leaves a policy behind.
    ctx.on_cleanup(_teardown(lambda: _delete_policy(aas, resource_id, refused),
                             "ObjectNotFoundException"))
    no_query_returns = copy.deepcopy(config)
    no_query_returns["CustomizedMetricSpecification"]["Metrics"][2]["ReturnData"] = False
    two_queries_return = copy.deepcopy(config)
    two_queries_return["CustomizedMetricSpecification"]["Metrics"][0]["ReturnData"] = True
    # The refusal is graded up to its reason; the upstream request details CloudWatch appends vary.
    expected_message = (
        f"Unable to create alarms for scaling policy {refused} due to reason: "
        "Exactly one element of the metrics list should return data.")
    for case, cfg in (("no query", no_query_returns), ("two queries", two_queries_return)):
        code, message, status = _refusal(lambda c=cfg: put(refused, c))
        reason = message.split(" (Service: ", 1)[0]
        assert (code, reason, status) == ("FailedResourceAccessException", expected_message,
                                          400), (
            f"with {case} returning data the refusal was {code!r} HTTP {status}: {message!r}")

    # Neither refusal stored a policy or left an alarm on the service.
    names = sorted(p["PolicyName"] for p in _policies(aas, resource_id))
    assert names == [control], f"policies after the refusals: {len(names)}, expected the control"
    own = sorted(a["AlarmName"] for a in _alarms_with_prefix(cw, f"TargetTracking-{resource_id}-"))
    assert own == alarm_names, f"{len(own)} alarm(s) on the service after the refusals, expected 2"

    # With the control gone, the refused name accepts the configuration with one returned query.
    _delete_policy(aas, resource_id, control)
    _wait(lambda: _alarms(cw, alarm_names), lambda left: left == [], ctx=ctx, cap_s=120,
          what="the deleted control policy's alarms removed")
    accepted = put(refused, config)
    assert len(accepted["Alarms"]) == 2, f"{len(accepted['Alarms'])} alarm(s) for the retry"
    after = {p["PolicyName"]: p for p in _policies(aas, resource_id)}
    assert sorted(after) == [refused], f"{len(after)} polic(ies) after the retry"
    retried = after[refused]["TargetTrackingScalingPolicyConfiguration"]
    assert retried["CustomizedMetricSpecification"].get("Metrics") == metrics, (
        f"the retried policy reads back {retried['CustomizedMetricSpecification']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
