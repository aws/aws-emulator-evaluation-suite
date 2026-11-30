"""fargate-arm64-task-definition-round-trips-environment-and-awslogs."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-arm64-task-definition-round-trips-environment-and-awslogs"
GROUP = "representation"
SERVICES = ["ecs"]

#: Twenty variables covering an empty value, a regex, a quoted shell command, a long numeric
#: string and an s3:// URI.
_ENV = {
    "SCHEMA_TYPE": "Generic",
    "TEST_SELECTOR": "nightly.*Check",
    "RUNTIME": "python3",
    "EXECUTION_COMMAND": "suite/run.sh",
    "HANDLER": "TaskHandler",
    "RUN_LOG_GROUP": "/sim2real/scheduled-checks",
    "RUN_LOG_STREAM_NAME": "scheduled-checks",
    "TARGET_REGION": "home-region",
    "IS_PROD": "false",
    "S3_LOCATION": "s3://sim2real-absent-bucket/pipelines/build-0001/artifact",
    "DOWNLOAD_TO": "/download/scheduled-check",
    "EXTRACT_TO": "/workspace/scheduled-check",
    "WORKSPACE_DIR": "/workspace/scheduled-check",
    "TIMEOUT": "54000000000",
    "RUN_TIMEOUT_VALUE": "54000000000",
    "BOOTSTRAP_COMMAND": 'echo "No setup step configured. Skipping setup."',
    "ECS_CONTAINER_STOP_TIMEOUT": "300",
    "PLATFORM_VERSION": "LATEST",
    "REPORT_ARTIFACTS": "false",
    "TOOL_OPTIONS": "",
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A 1 vCPU / 2 GB ARM64 Fargate task definition round-trips via DescribeTaskDefinition: cpu and
    memory as strings, runtimePlatform, awsvpc, FARGATE compatibilities, the shared role, all twenty
    environment variables exactly (an empty value stays present) and the awslogs configuration."""
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-ebecs-")
    role = _role(ctx, f"{tok}-task", "ecs-tasks.amazonaws.com")
    _family_cleanup(ctx, tok)
    log_group = f"/sim2real/{tok}"
    reg = _register(ctx, tok, role, env=_ENV, log_group=log_group)
    td = ecs.describe_task_definition(taskDefinition=reg["taskDefinitionArn"])["taskDefinition"]

    assert (td["family"], td["revision"], td["status"]) == (tok, 1, "ACTIVE"), (
        f"family/revision/status: {(td['family'], td['revision'], td['status'])!r}"
    )
    assert (td["cpu"], td["memory"]) == ("1024", "2048"), (
        f"cpu/memory must round-trip as the strings declared, got {(td.get('cpu'), td.get('memory'))!r}"
    )
    assert td["runtimePlatform"] == {"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"}, (
        f"runtimePlatform: {td.get('runtimePlatform')!r}"
    )
    assert td["networkMode"] == "awsvpc", f"networkMode: {td.get('networkMode')!r}"
    assert td["requiresCompatibilities"] == ["FARGATE"], f"requested: {td.get('requiresCompatibilities')!r}"
    assert "FARGATE" in td["compatibilities"], f"computed compatibilities lack FARGATE: {td['compatibilities']!r}"
    assert (td["taskRoleArn"], td["executionRoleArn"]) == (role, role), (
        f"one role as task and execution role: {(td.get('taskRoleArn'), td.get('executionRoleArn'))!r}"
    )

    containers = td["containerDefinitions"]
    assert len(containers) == 1, f"one container was declared, got {[c['name'] for c in containers]!r}"
    c = containers[0]
    assert (c["name"], c["essential"]) == ("CodeTestContainer", True), f"name/essential: {(c['name'], c.get('essential'))!r}"
    env_list = c["environment"]
    assert len(env_list) == len(_ENV), f"{len(_ENV)} variables declared, {len(env_list)} returned: {env_list!r}"
    env = {e["name"]: e["value"] for e in env_list}
    assert env == _ENV, (
        f"environment must round-trip exactly; differing keys "
        f"{sorted(k for k in set(env) | set(_ENV) if env.get(k) != _ENV.get(k))!r}"
    )
    assert env["TOOL_OPTIONS"] == "", f"an empty value must stay present and empty, got {env.get('TOOL_OPTIONS')!r}"
    assert c["logConfiguration"] == {"logDriver": "awslogs", "options": {
        "awslogs-group": log_group, "awslogs-region": ctx.region,
        "awslogs-stream-prefix": "scheduled-tests"}}, (
        f"logConfiguration: {c.get('logConfiguration')!r}"
    )


_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: raises unless the resource is already gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
