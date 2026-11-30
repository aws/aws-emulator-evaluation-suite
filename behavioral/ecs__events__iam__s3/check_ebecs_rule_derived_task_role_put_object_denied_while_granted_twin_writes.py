"""ebecs-rule-derived-task-role-put-object-denied-while-granted-twin-writes."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ebecs-rule-derived-task-role-put-object-denied-while-granted-twin-writes"
GROUP = "auth_enforcement"
SERVICES = ["ecs", "events", "iam", "s3"]

#: A fresh role is assumable, and its policy reaches S3, within seconds (measured); the bound
#: covers the tail. A ceiling to fail at, never an asserted latency.
_PROPAGATION_DEADLINE_S = 240.0
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]
_ARTIFACT_KEY = "pipelines/build-0001/artifact"
_RESULT_KEY = "pipelines/build-0001/result"
_ARTIFACT = b"build-0001 artifact bytes\n"
_RESULT = b"nightly suite result\n"
_SESSION_NAME = "sim2real-ebecs"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The task role derived from an EventBridge rule's ECS target holds only a read grant on the
    deployment bucket, so its PutObject is refused AccessDenied while a twin role with one extra
    grant succeeds at the same moment, pinning the refusal to the missing grant."""
    s3, iam = ctx.client("s3"), ctx.client("iam")
    ecs, events = ctx.client("ecs"), ctx.client("events")
    bucket = _deployment_bucket(ctx, s3)
    grant = _task_role_grant(bucket)
    team_role = _role(ctx, iam, "sim2real-ebecs-task-", _account_trust(ctx), grant)
    twin_grant = {"Version": "2012-10-17", "Statement": grant["Statement"] + [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    twin_role = _role(ctx, iam, "sim2real-ebecs-twin-", _account_trust(ctx), twin_grant)
    rule = _rule_estate(ctx, ecs, events, iam, team_role["arn"])

    # The diagnosis path: rule -> task definition -> task role -> its grant.
    target = events.list_targets_by_rule(Rule=rule)["Targets"]
    assert len(target) == 1, f"the rule should carry exactly one ECS target, lists {target!r}"
    td_arn = target[0]["EcsParameters"]["TaskDefinitionArn"]
    td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    assert td["taskRoleArn"] == team_role["arn"], (
        f"the pinned task definition should launch with the task role, names {td['taskRoleArn']!r}")
    derived = td["taskRoleArn"].rsplit("/", 1)[1]
    policies = iam.list_role_policies(RoleName=derived)["PolicyNames"]
    doc = iam.get_role_policy(RoleName=derived, PolicyName=policies[0])["PolicyDocument"]
    s3_actions = sorted(a for s in doc["Statement"] for a in _as_list(s["Action"]) if a.startswith("s3:"))
    assert s3_actions == ["s3:GetBucket*", "s3:GetObject*", "s3:List*"], (
        f"the derived task role should hold only the read grant, it holds {s3_actions!r}")

    s3.put_object(Bucket=bucket, Key=_ARTIFACT_KEY, Body=_ARTIFACT)
    team = ctx.client("s3", creds=_session(ctx, team_role["arn"]))
    twin = ctx.client("s3", creds=_session(ctx, twin_role["arn"]))

    # Positive control 1: both sessions read the seeded artifact through the shared read grant.
    for who, client in (("task role", team), ("twin", twin)):
        body = _poll(lambda c=client: _read_or_none(c, bucket, _ARTIFACT_KEY), lambda b: b is not None,
                     timeout_s=_PROPAGATION_DEADLINE_S, description=f"the {who} session reading the artifact")
        assert body == _ARTIFACT, f"the {who} session should read the seeded bytes, read {body!r}"
    # Positive control 2 (beat 6 by twin): the identical PutObject is allowed with the one extra grant.
    _poll(lambda: _put_allowed(twin, bucket), lambda ok: ok, timeout_s=_PROPAGATION_DEADLINE_S,
          description="the twin session's PutObject allowed")
    landed = s3.get_object(Bucket=bucket, Key=_RESULT_KEY)["Body"].read()
    assert landed == _RESULT, f"the owner should read the twin's result bytes, reads {landed!r}"
    s3.delete_object(Bucket=bucket, Key=_RESULT_KEY)
    gone = _code(lambda: s3.get_object(Bucket=bucket, Key=_RESULT_KEY))
    assert gone == ("NoSuchKey", "The specified key does not exist."), (
        f"the twin's result should be gone before the task role is graded, got {gone!r}")

    # The refusal: the rule-derived task role holds no s3:PutObject.
    refused = _refusal(lambda: team.put_object(Bucket=bucket, Key=_RESULT_KEY, Body=_RESULT))
    expected_message = (
        f'User: arn:aws:sts::{ctx.account}:assumed-role/{team_role["name"]}/{_SESSION_NAME} is not '
        f'authorized to perform: s3:PutObject on resource: "arn:aws:s3:::{bucket}/{_RESULT_KEY}" '
        f'because no identity-based policy allows the s3:PutObject action')
    assert refused == ("AccessDenied", expected_message), (
        f"the task role's PutObject should be AccessDenied with the identity-policy message, got {refused!r}")
    # Effect absent, read by the owner.
    absent = _code(lambda: s3.get_object(Bucket=bucket, Key=_RESULT_KEY))
    assert absent == ("NoSuchKey", "The specified key does not exist."), (
        f"the refused write must not land; the owner's GetObject reads {absent!r}")


# ===== helpers =====
def _account_trust(ctx) -> dict:
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}]}


def _task_role_grant(bucket: str) -> dict:
    """ScheduledTaskRunRoleDefaultPolicy's S3 statement, verbatim (the logs statement is dropped
    with the log group)."""
    arn = f"arn:aws:s3:::{bucket}"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject*", "s3:GetBucket*", "s3:List*"],
         "Resource": [arn, f"{arn}/*"]}]}


def _deployment_bucket(ctx, s3) -> str:
    """The stack's DeploymentBucket: SSE-S3, public access blocked, TLS-only bucket policy."""
    bucket = ctx.unique_name("sim2real-ebecs-deploy-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _RES_TAGS})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    arn = f"arn:aws:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}, "Resource": [arn, f"{arn}/*"]}]}))
    return bucket


def _role(ctx, iam, prefix: str, trust: dict, policy: dict) -> dict:
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS)["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="DefaultPolicy", PolicyDocument=json.dumps(policy))
    return {"name": name, "arn": arn}


def _network_estate(ctx, ec2) -> tuple[str, str]:
    """A private VPC, one subnet and a security group this check owns: the rule's target names
    them, but the rule is DISABLED so no task ever launches through them, and no ingress is
    needed either."""
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16",
                          TagSpecifications=[{"ResourceType": "vpc", "Tags": _RES_TAGS}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_vpc(VpcId=vpc)))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": _RES_TAGS}]
                                )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_subnet(SubnetId=subnet)))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ebecs-sg-"), VpcId=vpc,
        Description="sim2real ebecs rule target network, no ingress",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _RES_TAGS}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_security_group(GroupId=sg)))
    return subnet, sg


def _drop_net(fn, attempts: int = 24, delay_s: float = 5.0) -> None:
    """Delete one network resource this check minted, retrying while a dependency drains;
    RAISES on any other failure or when the dependency never clears."""
    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or i == attempts - 1:
                raise
            time.sleep(delay_s)


def _rule_estate(ctx, ecs, events, iam, task_role_arn: str) -> str:
    """Cluster, the Fargate ARM64 task definition, the EventBridge role and the cron rule whose
    ECS target pins the task definition's revision ARN (CloudFormation's Ref)."""
    subnet, sg_id = _network_estate(ctx, ctx.client("ec2"))
    cluster = ctx.unique_name("sim2real-ebecs-")
    ctx.on_cleanup(lambda: _quiet(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    cluster_arn = ecs.create_cluster(clusterName=cluster)["cluster"]["clusterArn"]
    td = ecs.register_task_definition(
        family=cluster, cpu="1024", memory="2048", networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        runtimePlatform={"cpuArchitecture": "ARM64", "operatingSystemFamily": "LINUX"},
        taskRoleArn=task_role_arn, executionRoleArn=task_role_arn,
        containerDefinitions=[{"name": "CodeTestContainer", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                               "essential": True, "environment": [
                                   {"name": "S3_LOCATION", "value": f"s3://{cluster}-absent/{_ARTIFACT_KEY}"}]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_def(ecs, td))
    events_role = _role(ctx, iam, "sim2real-ebecs-events-", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": task_role_arn}]})
    rule = ctx.unique_name("sim2real-ebecs-rule-")
    ctx.on_cleanup(lambda: _drop_rule(events, rule))
    events.put_rule(Name=rule, ScheduleExpression="cron(05 23 27 * ? *)", State="DISABLED",
                    Description="Monthly EventBridge rule to trigger scheduled ECS task", Tags=_RES_TAGS)
    put = events.put_targets(Rule=rule, Targets=[{
        "Id": "Target0", "Arn": cluster_arn, "RoleArn": events_role["arn"],
        "EcsParameters": {"TaskDefinitionArn": td, "TaskCount": 1, "LaunchType": "FARGATE",
                          "PlatformVersion": "LATEST", "NetworkConfiguration": {"awsvpcConfiguration": {
                              "Subnets": [subnet], "SecurityGroups": [sg_id], "AssignPublicIp": "ENABLED"}}}}])
    assert put["FailedEntryCount"] == 0, f"the rule's ECS target was not stored: {put['FailedEntries']!r}"
    return rule


def _session(ctx, role_arn: str) -> dict:
    """AssumeRole, retrying ONLY the not-yet-assumable refusal of a fresh role, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
                raise
        time.sleep(3)


def _read_or_none(client, bucket, key):
    """The object's bytes, or None while the session is still refused (policy propagation)."""
    try:
        return client.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDenied":
            return None
        raise


def _put_allowed(client, bucket) -> bool:
    try:
        client.put_object(Bucket=bucket, Key=_RESULT_KEY, Body=_RESULT)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDenied":
            return False
        raise


def _as_list(v):
    return [v] if isinstance(v, str) else list(v)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check (for asserting an absence)."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _quiet(fn, gone_code):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != gone_code:
            raise


def _drop_rule(events, rule):
    try:
        ids = [t["Id"] for t in events.list_targets_by_rule(Rule=rule)["Targets"]]
        if ids:
            events.remove_targets(Rule=rule, Ids=ids)
        events.delete_rule(Name=rule)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_task_def(ecs, td):
    ecs.deregister_task_definition(taskDefinition=td)
    ecs.delete_task_definitions(taskDefinitions=[td])


def _drop_role(iam, name):
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_bucket(s3, bucket):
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
