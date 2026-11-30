"""get-object-on-s3-location-bucket-rejected-while-deployment-bucket-serves."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-on-s3-location-bucket-rejected-while-deployment-bucket-serves"
GROUP = "error-propagation"
SERVICES = ["ecs", "iam", "s3"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_ARTIFACT = b"PK\x03\x04sim2real-artifact-bytes\n"


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The S3_LOCATION bucket an ECS task definition's environment names does not exist, so
    HeadBucket and GetObject against it fail, while the same key in the deployment bucket the
    task role can read serves the uploaded artifact byte-exactly."""
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-ebecs-")
    est = _task_estate(ctx, tok)
    loc_bucket, loc_key, _td = _location_parts(ctx, est["td_arn"])
    s3.put_object(Bucket=est["bucket"], Key=loc_key, Body=_ARTIFACT)

    body = s3.get_object(Bucket=est["bucket"], Key=loc_key)["Body"].read()
    assert body == _ARTIFACT, f"the deployment bucket must serve the artifact byte-exactly, got {body[:60]!r}"

    names = []
    for page in s3.get_paginator("list_buckets").paginate():
        names += [b["Name"] for b in page.get("Buckets", [])]
    assert est["bucket"] in names, f"ListBuckets must include the deployment bucket {est['bucket']!r}"
    assert loc_bucket not in names, f"ListBuckets must not include the S3_LOCATION bucket {loc_bucket!r}"

    try:
        s3.head_bucket(Bucket=loc_bucket)
        head = "200"
    except ClientError as exc:
        head = exc.response["Error"]["Code"]
    assert head == "404", f"HeadBucket on the S3_LOCATION bucket must be 404, got {head!r}"
    got = _error(lambda: s3.get_object(Bucket=loc_bucket, Key=loc_key))
    assert got == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"GetObject at S3_LOCATION must raise NoSuchBucket 'The specified bucket does not exist', got {got!r}"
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


def _error(fn) -> tuple:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
