"""pinned-revision-target-keeps-launching-old-revision-after-reregistration."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pinned-revision-target-keeps-launching-old-revision-after-reregistration"
GROUP = "event-propagation"
SERVICES = ["ecs", "events", "iam"]

#: Above 300 s on purpose: it lifts the suite's per-check budget, and a fresh events role is not
#: assumable for some seconds, so the first publications can be dropped by EventBridge.
_LAUNCH_DEADLINE_S = 420
_REPUBLISH_S = 30.0


@tags("axis:happy-path", "concern:e2e", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """Two EventBridge targets differ only in whether the task definition ARN they name carries a
    revision. After a second revision is registered, every matching event still launches revision 1
    for the pinned target and the new revision 2 for the revision-less family target."""
    ev = ctx.client("events")
    net = _network(ctx)
    tok = ctx.unique_name("sim2real-ebecs-")
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    rev1 = _register(ctx, tok, task_role, env={"BUILD": "1"}, cpu="256", memory="512")
    pinned_arn = rev1["taskDefinitionArn"]
    family_arn = pinned_arn.rsplit(":", 1)[0]
    assert pinned_arn.endswith(f"{tok}:1"), f"first revision must be :1, got {pinned_arn!r}"

    _rule(ctx, tok, EventPattern=json.dumps({"source": [tok]}))
    resp = ev.put_targets(Rule=tok, Targets=[
        _ecs_target("pinned", cluster_arn, ev_role, pinned_arn, net, marker="pinned"),
        _ecs_target("family", cluster_arn, ev_role, family_arn, net, marker="family"),
    ])
    assert resp["FailedEntryCount"] == 0, f"PutTargets rejected a target: {resp['FailedEntries']!r}"

    # The "code change": a new revision of the same family, registered AFTER the targets exist.
    rev2 = _register(ctx, tok, task_role, env={"BUILD": "2"}, cpu="256", memory="512")
    assert rev2["revision"] == 2, f"the re-registration must mint revision 2, got {rev2['revision']!r}"

    published = 0
    last_put = 0.0
    launched: dict = {}
    deadline = time.monotonic() + _LAUNCH_DEADLINE_S
    while time.monotonic() < deadline:
        if time.monotonic() - last_put > _REPUBLISH_S:
            put = ev.put_events(Entries=[{"Source": tok, "DetailType": "deploy", "Detail": "{}"}])
            assert put["FailedEntryCount"] == 0, f"PutEvents rejected the event: {put!r}"
            published, last_put = published + 1, time.monotonic()
        launched = _launched(ctx, tok)
        # Exit on ANY task from each target, never on the revision expected: the assertion below
        # must be able to fail.
        if {"pinned", "family"} <= set(launched):
            break
        time.sleep(5)
    assert {"pinned", "family"} <= set(launched), (
        f"after {published} event(s) in {_LAUNCH_DEADLINE_S}s the targets launched {sorted(launched)!r}, "
        f"expected one task per target"
    )

    pinned_revs = sorted({t["taskDefinitionArn"] for t in launched["pinned"]})
    family_revs = sorted({t["taskDefinitionArn"] for t in launched["family"]})
    assert pinned_revs == [pinned_arn], (
        f"the target pinned to {pinned_arn!r} launched {pinned_revs!r} — a pinned revision must not "
        f"follow the family to revision 2"
    )
    assert family_revs == [rev2["taskDefinitionArn"]], (
        f"the revision-less family target launched {family_revs!r}, expected the latest ACTIVE "
        f"revision {rev2['taskDefinitionArn']!r}"
    )
    tasks = launched["pinned"] + launched["family"]
    started_by = sorted({t.get("startedBy") for t in tasks})
    assert started_by == [f"events-rule/{tok}"], (
        f"EventBridge-launched tasks must carry startedBy 'events-rule/<rule>', got {started_by!r}"
    )
    groups = sorted({t.get("group") for t in tasks})
    assert groups == [f"family:{tok}"], f"both tasks belong to group family:{tok}, got {groups!r}"
    launch_types = sorted({t.get("launchType") for t in tasks})
    assert launch_types == ["FARGATE"], f"the targets ask for FARGATE, tasks report {launch_types!r}"


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _teardown(fn) -> None:
    """A cleanup step: a failed delete raises; only the resource's own not-found code means it is gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or code in ("NoSuchEntity", "NoSuchBucket"):
            return
        raise


def _retry_teardown(what: str, fn, retry_codes) -> None:
    """Retry a delete through a transient refusal (ENIs detaching, attachments updating); raises if
    it never lands."""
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
                raise
        time.sleep(10)
    raise RuntimeError(f"could not delete {what}: {code}")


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
            _teardown(lambda p=p: iam.delete_role_policy(RoleName=name, PolicyName=p))
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            _teardown(lambda p=p: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]))
        _teardown(lambda: iam.delete_role(RoleName=name))

    ctx.on_cleanup(_drop)
    return arn


def _cluster(ctx, name: str, fargate_providers: bool = False) -> str:
    """A cluster; its cleanup stops every task first and retries through busy attachments."""
    ecs = ctx.client("ecs")
    arn = ecs.create_cluster(clusterName=name, tags=[{"key": k, "value": v} for k, v in _TAGS.items()])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_teardown(
        f"cluster {name}", lambda: ecs.delete_cluster(cluster=name),
        ("UpdateInProgressException", "ClusterContainsTasksException")))
    ctx.on_cleanup(lambda: _stop_all_tasks(ctx, name))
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

    ctx.on_cleanup(_drop)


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

    ctx.on_cleanup(_drop)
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
