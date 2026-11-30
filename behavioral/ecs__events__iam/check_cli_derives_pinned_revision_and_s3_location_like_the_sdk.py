"""cli-derives-pinned-revision-and-s3-location-like-the-sdk."""

from __future__ import annotations

import json
import re
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cli-derives-pinned-revision-and-s3-location-like-the-sdk"
GROUP = "cli-parity"
SERVICES = ["ecs", "events", "iam"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's --query JMESPath filters over events, ecs and iam answers derive the same facts
    the SDK reads: the rule target's pinned task definition revision, the container's S3_LOCATION
    value, and the task role's inline read grant naming a bucket distinct from S3_LOCATION's.
    """
    from fidelity_tests_runner import require_tools

    require_tools("aws")
    ev, ecs, iam = ctx.client("events"), ctx.client("ecs"), ctx.client("iam")
    net = _network(ctx)
    tok = ctx.unique_name("sim2real-ebecs-")
    deploy_bucket = f"{tok}-deploy"
    s3_location = f"s3://{tok}-absent/pipelines/build-0001/artifact"
    cluster_arn = _cluster(ctx, tok)
    role_name = f"{tok}-task"
    task_role = _role(ctx, role_name, "ecs-tasks.amazonaws.com")
    iam.put_role_policy(RoleName=role_name, PolicyName="ScheduledTaskRunRoleDefaultPolicy",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": ["s3:GetObject*", "s3:GetBucket*", "s3:List*"],
                            "Resource": [f"arn:aws:s3:::{deploy_bucket}", f"arn:aws:s3:::{deploy_bucket}/*"]}]}))
    ev_role = _events_role(ctx, f"{tok}-ev", task_role)
    _family_cleanup(ctx, tok)
    td_arn = _register(ctx, tok, task_role, env={"SCHEMA_TYPE": "Generic", "S3_LOCATION": s3_location,
                                                 "TOOL_OPTIONS": ""})["taskDefinitionArn"]
    _rule(ctx, tok, ScheduleExpression="cron(05 23 27 * ? *)")
    resp = ev.put_targets(Rule=tok, Targets=[_ecs_target("Target0", cluster_arn, ev_role, td_arn, net)])
    assert resp["FailedEntryCount"] == 0, f"PutTargets rejected the target: {resp['FailedEntries']!r}"

    def _cli(service, *args):
        """Every subprocess that can reach AWS is launched with ctx.subprocess_env()."""
        proc = subprocess.run(["aws", service, *args, "--region", ctx.region, "--output", "text"],
                              env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, f"`aws {service} {args[0]}` failed {proc.returncode}: {proc.stderr[-400:]!r}"
        return proc.stdout.strip()

    cli_td = _cli("events", "list-targets-by-rule", "--rule", tok,
                  "--query", "Targets[0].EcsParameters.TaskDefinitionArn")
    sdk_td = ev.list_targets_by_rule(Rule=tok)["Targets"][0]["EcsParameters"]["TaskDefinitionArn"]
    assert cli_td == sdk_td == td_arn, f"CLI {cli_td!r} / SDK {sdk_td!r} / registered {td_arn!r} must agree"
    assert re.fullmatch(rf".*:task-definition/{re.escape(tok)}:1", cli_td), (
        f"the target must name the family WITH its revision, got {cli_td!r}"
    )

    cli_loc = _cli("ecs", "describe-task-definition", "--task-definition", cli_td, "--query",
                   "taskDefinition.containerDefinitions[0].environment[?name=='S3_LOCATION'].value | [0]")
    sdk_env = {e["name"]: e["value"] for e in
               ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]["containerDefinitions"][0]["environment"]}
    assert cli_loc == sdk_env["S3_LOCATION"] == s3_location, (
        f"S3_LOCATION: CLI {cli_loc!r} / SDK {sdk_env.get('S3_LOCATION')!r} / declared {s3_location!r}"
    )
    loc_bucket = re.sub(r"^s3://([^/]+)/.*", r"\1", cli_loc)

    cli_role = _cli("ecs", "describe-task-definition", "--task-definition", cli_td,
                    "--query", "taskDefinition.taskRoleArn")
    assert cli_role == task_role, f"the CLI reads taskRoleArn {cli_role!r}, expected {task_role!r}"
    role = cli_role.rsplit("/", 1)[-1]
    policy = _cli("iam", "list-role-policies", "--role-name", role, "--query", "PolicyNames[0]")
    assert policy == "ScheduledTaskRunRoleDefaultPolicy", f"first inline policy is {policy!r}"
    resources = _cli("iam", "get-role-policy", "--role-name", role, "--policy-name", policy,
                     "--query", "PolicyDocument.Statement[].Resource")
    buckets = sorted({m for m in re.findall(r"s3:::([a-z0-9.-]+)", resources)})
    assert buckets == [deploy_bucket], (
        f"the task role's read grant must name only the deployment bucket, derived {buckets!r} from "
        f"{resources!r}"
    )
    assert loc_bucket != deploy_bucket and loc_bucket == f"{tok}-absent", (
        f"S3_LOCATION's bucket {loc_bucket!r} must be the hard-coded one, not the granted {deploy_bucket!r}"
    )


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: raises on anything but the resource's own not-found code."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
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
    raise RuntimeError(f"could not delete {what}: timed out, last code {code}")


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
    """An EventBridge invocation role: ecs:RunTask on * and iam:PassRole on the task role only."""
    arn = _role(ctx, name, "events.amazonaws.com", max_session_s=3600)
    ctx.client("iam").put_role_policy(RoleName=name, PolicyName="EventBridgeRoleDefaultPolicy",
                                      PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                                          {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": "*"},
                                          {"Effect": "Allow", "Action": "iam:PassRole", "Resource": pass_role_arn}]}))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
