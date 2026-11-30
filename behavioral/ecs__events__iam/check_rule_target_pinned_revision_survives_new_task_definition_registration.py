"""rule-target-pinned-revision-survives-new-task-definition-registration."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-target-pinned-revision-survives-new-task-definition-registration"
GROUP = "representation"
SERVICES = ["ecs", "events", "iam"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Registering a new revision moves the family's resolution (DescribeTaskDefinition by family
    name returns the new revision) but moves neither EventBridge target: the pinned target still
    reads back revision 1 (ACTIVE), the revision-less one still reads back the bare family ARN."""
    ev, ecs = ctx.client("events"), ctx.client("ecs")
    net = _network(ctx)
    tok = ctx.unique_name("sim2real-ebecs-")
    cluster_arn = _cluster(ctx, tok)
    task_role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    rev1 = _register(ctx, tok, task_role, env={"BUILD": "1"})["taskDefinitionArn"]
    family_arn = rev1.rsplit(":", 1)[0]
    _rule(ctx, tok, ScheduleExpression="cron(05 23 27 * ? *)")
    resp = ev.put_targets(Rule=tok, Targets=[
        _ecs_target("pinned", cluster_arn, ev_role, rev1, net),
        _ecs_target("family", cluster_arn, ev_role, family_arn, net),
    ])
    assert resp["FailedEntryCount"] == 0, f"PutTargets rejected a target: {resp['FailedEntries']!r}"

    rev2 = _register(ctx, tok, task_role, env={"BUILD": "2"})
    assert rev2["revision"] == 2, f"re-registering the family must mint revision 2, got {rev2['revision']!r}"
    latest = ecs.describe_task_definition(taskDefinition=tok)["taskDefinition"]
    assert latest["taskDefinitionArn"] == rev2["taskDefinitionArn"], (
        f"the bare family must resolve to the newest ACTIVE revision, got {latest['taskDefinitionArn']!r}"
    )
    env = {e["name"]: e["value"] for e in latest["containerDefinitions"][0]["environment"]}
    assert env == {"BUILD": "2"}, f"the family's latest revision must carry the new build, got {env!r}"

    pinned = ecs.describe_task_definition(taskDefinition=rev1)["taskDefinition"]
    assert (pinned["revision"], pinned["status"]) == (1, "ACTIVE"), (
        f"revision 1 must remain describable and ACTIVE, got {(pinned['revision'], pinned['status'])!r}"
    )
    stored = {t["Id"]: t["EcsParameters"]["TaskDefinitionArn"] for t in ev.list_targets_by_rule(Rule=tok)["Targets"]}
    assert stored == {"pinned": rev1, "family": family_arn}, (
        f"a new revision must not rewrite either target; got {stored!r}, expected "
        f"{ {'pinned': rev1, 'family': family_arn}!r}"
    )


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: returns if the resource is already gone, else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or code in ("NoSuchEntity", "NoSuchBucket"):
            return
        raise RuntimeError(f"could not delete {what}: {code}") from exc


def _retry_teardown(what: str, fn, retry_codes) -> None:
    """Retry a delete through a transient refusal (ENIs detaching, attachments updating); raises on
    a non-retryable failure or once the retry budget runs out."""
    deadline = time.monotonic() + _TEARDOWN_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in retry_codes or time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {code}") from exc
        time.sleep(10)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
