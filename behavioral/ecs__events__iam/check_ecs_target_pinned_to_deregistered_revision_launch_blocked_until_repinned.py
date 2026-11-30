"""ecs-target-pinned-to-deregistered-revision-launch-blocked-until-repinned."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-pinned-to-deregistered-revision-launch-blocked-until-repinned"
GROUP = "event-propagation"
SERVICES = ["ecs", "events", "iam"]

_LAUNCH_DEADLINE_S = 420
_REPUBLISH_S = 30.0


@tags("axis:negative-delivery", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target pinned to a revision that has since been DEREGISTERED launches nothing, while a
    sibling target on the same rule, pinned to the live revision, launches a task for every event.
    Re-pinning the broken target to the live revision (one PutTargets, same target Id) repairs it.
    """
    ev, ecs = ctx.client("events"), ctx.client("ecs")
    net = _network(ctx)
    tok = ctx.unique_name("sim2real-ebecs-")
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    rev1 = _register(ctx, tok, task_role, env={"BUILD": "1"}, cpu="256", memory="512")["taskDefinitionArn"]
    rev2 = _register(ctx, tok, task_role, env={"BUILD": "2"}, cpu="256", memory="512")["taskDefinitionArn"]
    status = ecs.deregister_task_definition(taskDefinition=rev1)["taskDefinition"]["status"]
    assert status == "INACTIVE", f"deregistering revision 1 must leave it INACTIVE, got {status!r}"

    _rule(ctx, tok, EventPattern=json.dumps({"source": [tok]}))
    resp = ev.put_targets(Rule=tok, Targets=[
        _ecs_target("control", cluster_arn, ev_role, rev2, net, marker="control"),
        _ecs_target("broken", cluster_arn, ev_role, rev1, net, marker="broken"),
    ])
    assert resp["FailedEntryCount"] == 0, (
        f"PutTargets must accept a pin to an INACTIVE revision (the refusal is at launch), got "
        f"{resp['FailedEntries']!r}"
    )

    def _publish() -> None:
        put = ev.put_events(Entries=[{"Source": tok, "DetailType": "deploy", "Detail": "{}"}])
        assert put["FailedEntryCount"] == 0, f"PutEvents rejected the event: {put!r}"

    def _await(pred, republish: bool, what: str) -> dict:
        last_put, seen = 0.0, {}
        deadline = time.monotonic() + _LAUNCH_DEADLINE_S
        while time.monotonic() < deadline:
            if republish and time.monotonic() - last_put > _REPUBLISH_S:
                _publish()
                last_put = time.monotonic()
            seen = _launched(ctx, tok)
            if pred(seen):
                return seen
            time.sleep(5)
        raise AssertionError(f"{what} within {_LAUNCH_DEADLINE_S}s; launched: "
                             f"{ {k: len(v) for k, v in seen.items()}!r}")

    # Barrier 1: the control target launches (republishing covers the events role's propagation).
    first = _await(lambda s: len(s.get("control", [])) >= 1, True, "the control target never launched")
    n_control = len(first["control"])
    # Barrier 2: one FURTHER event, published once the path is proven live, also launches.
    _publish()
    second = _await(lambda s: len(s.get("control", [])) > n_control, False,
                    "the control target did not launch for the post-barrier event")
    broken = second.get("broken", [])
    assert broken == [], (
        f"the target pinned to deregistered {rev1!r} launched "
        f"{[(t['taskArn'], t['taskDefinitionArn']) for t in broken]!r}"
    )
    control_revs = sorted({t["taskDefinitionArn"] for t in second["control"]})
    assert control_revs == [rev2], f"the control target launched {control_revs!r}, expected {rev2!r}"

    # Repair exactly the one broken thing: re-pin the same target Id to the live revision.
    resp = ev.put_targets(Rule=tok, Targets=[
        _ecs_target("broken", cluster_arn, ev_role, rev2, net, marker="broken")])
    assert resp["FailedEntryCount"] == 0, f"re-pinning was rejected: {resp['FailedEntries']!r}"
    pinned = [t["EcsParameters"]["TaskDefinitionArn"] for t in ev.list_targets_by_rule(Rule=tok)["Targets"]
              if t["Id"] == "broken"]
    assert pinned == [rev2], f"the re-pinned target reads back {pinned!r}, expected [{rev2!r}]"
    repaired = _await(lambda s: len(s.get("broken", [])) >= 1, True,
                      "after re-pinning to the live revision the target still launched nothing")
    repaired_revs = sorted({t["taskDefinitionArn"] for t in repaired["broken"]})
    assert repaired_revs == [rev2], f"the repaired target launched {repaired_revs!r}, expected {rev2!r}"


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: returns once the resource's own not-found code says it is gone, else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or code in ("NoSuchEntity", "NoSuchBucket"):
            return
        raise RuntimeError(f"{what}: {code}: {exc}") from exc


def _retry_teardown(what: str, fn, retry_codes) -> None:
    """Retry a delete through a transient refusal (ENIs detaching, attachments updating)."""
    deadline = time.monotonic() + _TEARDOWN_S
    code = "unattempted"
    while time.monotonic() < deadline:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in retry_codes:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(10)
    raise AssertionError(f"could not delete {what} within {_TEARDOWN_S}s: last error {code}")


def _network(ctx) -> dict:
    """The run's shared network: its VPC, its first public subnet and its security group.

    Nothing is created here, and the check never modifies the shared network.
    """
    net = ctx.network()
    return {"vpc": net.vpc_id, "subnet": net.subnet_ids[0], "sg": net.security_group_id}


def _role(ctx, name: str, service: str, max_session_s: int | None = None) -> str:
    """A role trusting one service principal; its cleanup strips every policy first."""
    iam = ctx.client("iam")
    kwargs = {}
    if max_session_s is not None:
        kwargs["MaxSessionDuration"] = max_session_s
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["Role"]["Arn"]

    def _drop() -> None:
        for p in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            _quiet(f"inline policy {p} on {name}", lambda p=p: iam.delete_role_policy(RoleName=name, PolicyName=p))
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            _quiet(f"managed policy on {name}",
                   lambda p=p: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]))
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(lambda: _quiet(f"role {name}", _drop))
    return arn


def _cluster(ctx, name: str, fargate_providers: bool = False) -> str:
    """A cluster; its cleanup stops every task first and retries through busy attachments."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": k, "value": v} for k, v in _TAGS.items()])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_teardown(
        f"cluster {name}", lambda: ecs.delete_cluster(cluster=name),
        ("UpdateInProgressException", "ClusterContainsTasksException")))
    ctx.on_cleanup(lambda: _quiet(f"tasks in {name}", lambda: _stop_all_tasks(ctx, name)))
    if fargate_providers:
        ecs.put_cluster_capacity_providers(cluster=name, capacityProviders=["FARGATE", "FARGATE_SPOT"],
                                           defaultCapacityProviderStrategy=[])
    return arn


def _stop_all_tasks(ctx, cluster: str) -> None:
    ecs = ctx.client("ecs")
    for arn in ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING").get("taskArns", []):
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")


def _family_cleanup(ctx, family: str) -> None:
    """Register ONCE per family: deregister every ACTIVE revision, then delete the INACTIVE ones."""
    ecs = ctx.client("ecs")

    def _drop() -> None:
        for arn in ecs.list_task_definitions(familyPrefix=family, status="ACTIVE").get("taskDefinitionArns", []):
            ecs.deregister_task_definition(taskDefinition=arn)
        inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE").get("taskDefinitionArns", [])
        if inactive:
            ecs.delete_task_definitions(taskDefinitions=inactive[:10])

    ctx.on_cleanup(lambda: _quiet(f"task definition family {family}", _drop))


def _container(env: dict | None = None, log_group: str | None = None, region: str | None = None) -> dict:
    cd = {"name": "CodeTestContainer", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
          "essential": True,
          "environment": [{"name": k, "value": v} for k, v in (env or {}).items()]}
    if log_group:
        cd["logConfiguration"] = {"logDriver": "awslogs", "options": {
            "awslogs-group": log_group, "awslogs-region": region, "awslogs-stream-prefix": "scheduled-tests"}}
    return cd


def _register(ctx, family: str, role_arn: str | None = None, env: dict | None = None,
              log_group: str | None = None, cpu: str = "1024", memory: str = "2048") -> dict:
    kwargs = {}
    if role_arn:
        kwargs.update(taskRoleArn=role_arn, executionRoleArn=role_arn)
    return ctx.client("ecs").register_task_definition(
        family=family, cpu=cpu, memory=memory, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        runtimePlatform={"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"},
        containerDefinitions=[_container(env, log_group, ctx.region)], **kwargs)["taskDefinition"]


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target before the delete."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["RuleArn"]

    def _drop() -> None:
        ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name).get("Targets", [])]
        if ids:
            ev.remove_targets(Rule=name, Ids=ids)
        ev.delete_rule(Name=name)

    ctx.on_cleanup(lambda: _quiet(f"rule {name}", _drop))
    return arn


def _ecs_target(tid: str, cluster_arn: str, role_arn: str, td_arn: str, net: dict, *,
                assign_public_ip: str = "ENABLED", marker: str | None = None) -> dict:
    target = {"Id": tid, "Arn": cluster_arn, "RoleArn": role_arn, "EcsParameters": {
        "TaskDefinitionArn": td_arn, "LaunchType": "FARGATE", "PlatformVersion": "LATEST",
        "NetworkConfiguration": {"awsvpcConfiguration": {
            "Subnets": [net["subnet"]], "SecurityGroups": [net["sg"]], "AssignPublicIp": assign_public_ip}}}}
    if marker is not None:
        target["Input"] = json.dumps({"containerOverrides": [{"name": "CodeTestContainer", "environment": [
            {"name": "SIM2REAL_TARGET", "value": marker}]}]})
    return target


def _events_role(ctx, name: str, pass_role_arn: str) -> str:
    """The estate's EventBridge role: ecs:RunTask on * and iam:PassRole on the task role only."""
    arn = _role(ctx, name, "events.amazonaws.com", max_session_s=3600)
    ctx.client("iam").put_role_policy(RoleName=name, PolicyName="EventBridgeRoleDefaultPolicy",
                                      PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                                          {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": "*"},
                                          {"Effect": "Allow", "Action": "iam:PassRole", "Resource": pass_role_arn}]}))
    return arn


def _launched(ctx, cluster: str) -> dict:
    """marker -> the task description, for every task (running or stopped) carrying a marker."""
    ecs = ctx.client("ecs")
    arns = []
    for status in ("RUNNING", "STOPPED"):
        arns += ecs.list_tasks(cluster=cluster, desiredStatus=status).get("taskArns", [])
    out: dict = {}
    for i in range(0, len(arns), 100):
        for task in ecs.describe_tasks(cluster=cluster, tasks=arns[i:i + 100]).get("tasks", []):
            for o in task.get("overrides", {}).get("containerOverrides", []):
                for e in o.get("environment", []):
                    if e["name"] == "SIM2REAL_TARGET":
                        out.setdefault(e["value"], []).append(task)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
