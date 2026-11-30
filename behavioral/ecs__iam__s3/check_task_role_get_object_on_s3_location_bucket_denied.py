"""task-role-get-object-on-s3-location-bucket-denied."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-role-get-object-on-s3-location-bucket-denied"
GROUP = "permission-chain"
SERVICES = ["ecs", "iam", "s3"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The task definition's own role, asked about the object its own S3_LOCATION variable names, is
    DENIED: the simulator computes s3:GetObject on that object as implicitDeny, while the same
    action on the role's granted deployment bucket is allowed, and s3:PutObject there is denied too.
    """
    iam = ctx.client("iam")
    tok = ctx.unique_name("sim2real-ebecs-")
    est = _task_estate(ctx, tok)
    loc_bucket, loc_key, td = _location_parts(ctx, est["td_arn"])
    assert loc_bucket != est["bucket"], f"S3_LOCATION must name a bucket other than {est['bucket']!r}"
    role = td["taskRoleArn"]
    assert role == est["role"], f"the task definition's role is {role!r}, expected {est['role']!r}"

    def _decide(action: str, resource: str) -> str:
        res = iam.simulate_principal_policy(PolicySourceArn=role, ActionNames=[action],
                                            ResourceArns=[resource])["EvaluationResults"]
        assert len(res) == 1, f"one pair simulated, got {res!r}"
        return res[0]["EvalDecision"]

    granted = f"arn:aws:s3:::{est['bucket']}/{loc_key}"
    assert _decide("s3:GetObject", granted) == "allowed", (
        f"the role's read grant must allow s3:GetObject on {granted!r}"
    )
    put = _decide("s3:PutObject", granted)
    assert put == "implicitDeny", f"the grant is read-only; s3:PutObject must be implicitDeny, got {put!r}"
    wrong = f"arn:aws:s3:::{loc_bucket}/{loc_key}"
    got = _decide("s3:GetObject", wrong)
    assert got == "implicitDeny", (
        f"s3:GetObject on the S3_LOCATION object {wrong!r} must be implicitDeny for the task role, got {got!r}"
    )


def _task_estate(ctx, tok: str) -> dict:
    """The estate's task half: a deployment bucket, the ScheduledTaskRunRole (ecs-tasks trust, the
    AWS-managed execution policy, a read grant on the deployment bucket ONLY) and a task definition
    whose S3_LOCATION names a DIFFERENT, nonexistent bucket: the injected fault, in shape."""
    s3, iam = ctx.client("s3"), ctx.client("iam")
    bucket = f"{tok}-deploy"
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    role_name = f"{tok}-task"
    role = _role(ctx, role_name, "ecs-tasks.amazonaws.com")
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY)
    iam.put_role_policy(RoleName=role_name, PolicyName="ScheduledTaskRunRoleDefaultPolicy",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": ["s3:GetObject*", "s3:GetBucket*", "s3:List*"],
                            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))
    location = f"s3://{tok}-absent/pipelines/build-0001/artifact"
    _family_cleanup(ctx, tok)
    td = _register(ctx, tok, role, env={"S3_LOCATION": location, "RUNTIME": "python3"})
    return {"bucket": bucket, "role": role, "role_name": role_name, "location": location,
            "td_arn": td["taskDefinitionArn"]}


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _location_parts(ctx, td_arn: str) -> tuple:
    """S3_LOCATION read back from the task definition at run time, split into (bucket, key, td)."""
    td = ctx.client("ecs").describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    env = {e["name"]: e["value"] for e in td["containerDefinitions"][0]["environment"]}
    location = env.get("S3_LOCATION", "")
    m = re.fullmatch(r"s3://([^/]+)/(.+)", location)
    assert m, f"S3_LOCATION must be an s3:// URI, the task definition carries {location!r}"
    return m.group(1), m.group(2), td


# ===== helpers =====
_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: returns on the resource's own not-found code, raises everything else."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or code in ("NoSuchEntity", "NoSuchBucket"):
            return
        raise RuntimeError(f"{what}: {code}: {exc}") from exc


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
