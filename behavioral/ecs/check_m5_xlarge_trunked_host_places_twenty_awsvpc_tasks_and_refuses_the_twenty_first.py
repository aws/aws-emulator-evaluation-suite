"""m5-xlarge-trunked-host-places-twenty-awsvpc-tasks-and-refuses-the-twenty-first."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m5-xlarge-trunked-host-places-twenty-awsvpc-tasks-and-refuses-the-twenty-first"
GROUP = "task-placement"
SERVICES = ["ecs"]

INSTANCE_TYPE = "m5.xlarge"
AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
# awsvpc tasks per container instance, from the guide's table for this type.
LIMIT_TRUNKED = 20
LIMIT_UNTRUNKED = 3
LABEL = {"Key": "sim2real", "Value": "eni-trunk-density"}
# Amazon Linux 2023 minimal, manifest list, pinned by digest.
IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
         "25794959aab7b0b78fc72e6d4efc8231edb514e90b776be67dd693d2f7ecbd84")
JOIN_WAIT_S = 900
TASK_WAIT_S = 420
GONE_WAIT_S = 360


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s; raise with the last value at the deadline."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 150))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _backoff(fn, codes: tuple, attempts: int = 9):
    """Call ``fn``, retrying with backoff while it answers one of ``codes``."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))
    return None


def _host_role(ctx, iam, sts, value: str):
    """An instance profile whose role holds awsvpcTrunking=``value`` as its own principal setting."""
    name = ctx.unique_name(f"sim2real-trunk-{value[:2]}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"}]}
    allowed = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance",
                   "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:StartTelemetrySession",
                   "ecs:Submit*", "ecs:UpdateContainerInstancesState", "ecs:PutAccountSetting",
                   "ecs:DeleteAccountSetting", "ecs:ListAccountSettings"],
        "Resource": "*"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="host", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="host"), "NoSuchEntity"))
    profile = iam.create_instance_profile(InstanceProfileName=name, Tags=[LABEL])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_instance_profile(InstanceProfileName=n),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.remove_role_from_instance_profile(InstanceProfileName=n, RoleName=n),
        "NoSuchEntity"))

    # A fresh trust policy is refused by AssumeRole until IAM has propagated it.
    creds = _backoff(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=ctx.unique_name("sim2real-trunk-")[:64])["Credentials"],
        ("AccessDenied",))
    as_role = ctx.client("ecs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    put = _backoff(lambda: as_role.put_account_setting(name="awsvpcTrunking", value=value),
                   ("AccessDeniedException",))["setting"]
    ctx.on_cleanup(_teardown(lambda c=as_role: c.delete_account_setting(name="awsvpcTrunking"),
                             "ResourceNotFoundException"))
    assert (put["name"], put["value"], put["principalArn"]) == ("awsvpcTrunking", value, role_arn), (
        f"the role's own setting came back as {put!r}")
    effective = _poll(
        ctx, lambda: as_role.list_account_settings(name="awsvpcTrunking", effectiveSettings=True)["settings"],
        lambda st: [(s["value"], s["principalArn"]) for s in st] == [(value, role_arn)],
        budget_s=60, what=f"the role's effective awsvpcTrunking {value!r}")
    assert len(effective) == 1, f"one effective setting expected, got {effective!r}"
    return profile


def _cluster(ctx, ecs, suffix: str) -> str:
    name = ctx.unique_name(f"sim2real-trunk-{suffix}-")
    ecs.create_cluster(clusterName=name, tags=[{"key": LABEL["Key"], "value": LABEL["Value"]}])
    ctx.on_cleanup(_teardown(lambda n=name: _backoff(
        lambda: ecs.delete_cluster(cluster=n),
        ("ClusterContainsContainerInstancesException", "ClusterContainsTasksException")),
        "ClusterNotFoundException"))
    return name


def _launch(ctx, ec2, image_id: str, profile: str, subnet: str, group: str, cluster: str) -> str:
    config = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    # A new instance profile is refused by RunInstances until IAM has propagated it.
    out = _backoff(lambda: ec2.run_instances(
        ImageId=image_id, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        IamInstanceProfile={"Arn": profile}, SubnetId=subnet, SecurityGroupIds=[group],
        UserData=base64.b64encode(config.encode()).decode(),
        TagSpecifications=[{"ResourceType": "instance", "Tags": [LABEL]},
                           {"ResourceType": "volume", "Tags": [LABEL]}]),
        ("InvalidParameterValue",))
    instance_id = out["Instances"][0]["InstanceId"]

    def _terminate(i=instance_id):
        ec2.terminate_instances(InstanceIds=[i])
        _poll(ctx, lambda: [x["State"]["Name"] for r in ec2.describe_instances(InstanceIds=[i])["Reservations"]
                            for x in r["Instances"]],
              lambda st: st == ["terminated"], budget_s=GONE_WAIT_S, what="the instance terminated")

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"instance id shape: {instance_id!r}"
    return instance_id


def _registered(ctx, ecs, cluster: str, instance_id: str) -> dict:
    def read():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        found = ecs.describe_container_instances(
            cluster=cluster, containerInstances=arns)["containerInstances"] if arns else []
        return [c for c in found if c["ec2InstanceId"] == instance_id]

    def _deregister():
        for host in read():
            if host["status"] != "INACTIVE":
                ecs.deregister_container_instance(
                    cluster=cluster, containerInstance=host["containerInstanceArn"], force=True)
        # The trunk interface is released while the instance is DEREGISTERING.
        _poll(ctx, lambda: [h["status"] for h in read() if h["status"] != "INACTIVE"],
              lambda s: s == [], budget_s=GONE_WAIT_S, what="the host INACTIVE")

    # Registered before the wait, so a host that joins late is still deregistered.
    ctx.on_cleanup(_teardown(_deregister, "ClusterNotFoundException"))
    host = _poll(ctx, read, lambda hs: bool(hs) and hs[0]["status"] == "ACTIVE" and hs[0]["agentConnected"],
                 budget_s=JOIN_WAIT_S, what=f"{INSTANCE_TYPE} host ACTIVE in {cluster}")[0]
    arn = host["containerInstanceArn"]
    assert ":container-instance/" in arn, f"container instance ARN shape: {arn!r}"
    return host


def _stop_every(ctx, ecs, cluster: str, arns: list) -> None:
    """Stop every task the check started there and wait until each is STOPPED."""
    if not arns:
        return
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="check complete")
    for start in range(0, len(arns), 100):
        part = arns[start:start + 100]
        _poll(ctx, lambda p=part: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=p)["tasks"]],
              lambda s, p=part: len(s) == len(p) and set(s) == {"STOPPED"},
              budget_s=GONE_WAIT_S, what="every task STOPPED")


def _bare(ci_arn: str) -> str:
    """The container instance ARN in the form ``failures[].arn`` carries, without the cluster."""
    head, _, tail = ci_arn.partition(":container-instance/")
    return f"{head}:container-instance/{tail.rsplit('/', 1)[-1]}"


def _place(ecs, cluster, taskdef, subnet, group, count, marker, started):
    """RunTask ``count`` copies in batches of ten; return (placed tasks, failures)."""
    tasks, failures = [], []
    while count > 0:
        out = ecs.run_task(
            cluster=cluster, taskDefinition=taskdef, launchType="EC2", count=min(count, 10),
            startedBy=marker, networkConfiguration={"awsvpcConfiguration": {
                "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "DISABLED"}})
        started.extend(t["taskArn"] for t in out["tasks"])
        tasks += out["tasks"]
        failures += out["failures"]
        count -= 10
    return tasks, failures


def _fill(ctx, ecs, cluster, host, taskdef, subnet, group, limit, started):
    """Place ``limit`` tasks on the host, see them RUNNING on their own interfaces, then one more."""
    ci_arn = host["containerInstanceArn"]
    tasks, failures = _place(ecs, cluster, taskdef, subnet, group, limit, "sim2real-at-limit", started)
    assert failures == [], f"{cluster}: copies within the limit of {limit} were refused: {failures!r}"
    assert [t["containerInstanceArn"] for t in tasks] == [ci_arn] * limit, (
        f"{cluster}: expected {limit} tasks on the one host, got {len(tasks)}")
    arns = [t["taskArn"] for t in tasks]
    assert all(":task/" in a for a in arns), f"task ARN shape: {arns!r}"
    running = _poll(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
                    lambda ts: len(ts) == limit and all(t["lastStatus"] == "RUNNING" for t in ts),
                    budget_s=TASK_WAIT_S, what=f"{limit} tasks RUNNING in {cluster}")
    interfaces = {d["value"] for t in running for a in t["attachments"]
                  if a["type"] == "ElasticNetworkInterface" for d in a["details"]
                  if d["name"] == "networkInterfaceId"}
    assert len(interfaces) == limit, f"{cluster}: {limit} tasks hold {len(interfaces)} distinct interfaces"

    extra, refused = _place(ecs, cluster, taskdef, subnet, group, 1, "sim2real-past-limit", started)
    assert extra == [], f"{cluster}: copy {limit + 1} was placed: {extra!r}"
    assert [(f["arn"], f["reason"]) for f in refused] == [(_bare(ci_arn), "RESOURCE:ENI")], (
        f"{cluster}: expected one RESOURCE:ENI failure for copy {limit + 1}, got {refused!r}")
    stray = ecs.list_tasks(cluster=cluster, startedBy="sim2real-past-limit")["taskArns"]
    assert stray == [], f"{cluster}: the refused request left {len(stray)} task(s)"
    return arns


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "resource:account-singleton:ecs-account-settings")
def run(ctx) -> None:
    """An m5.xlarge host whose role enables awsvpcTrunking runs twenty awsvpc tasks and refuses
    the twenty-first with RESOURCE:ENI; its untrunked twin refuses the fourth, and a stopped
    task frees a slot the identical request then takes.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-eni.html
    """
    ecs, ec2, iam, sts = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam"), ctx.client("sts")

    net = ctx.network()
    pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])
    offered = {o["Location"] for page in pages for o in page["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {INSTANCE_TYPE}: {net.availability_zones!r}"
    subnet = net.subnets[zones[0]]

    trunked = _cluster(ctx, ecs, "on")
    plain = _cluster(ctx, ecs, "off")

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-trunk-"), VpcId=net.vpc_id,
        Description="sim2real task interfaces, no inbound rule",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [LABEL]}])["GroupId"]
    # A task interface can outlive its STOPPED task for a while, holding the group.
    ctx.on_cleanup(_teardown(lambda g=group: _backoff(
        lambda: ec2.delete_security_group(GroupId=g), ("DependencyViolation",)), "InvalidGroup.NotFound"))

    taskdef = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-trunk-"), requiresCompatibilities=["EC2"], networkMode="awsvpc",
        containerDefinitions=[{"name": "idle", "image": IMAGE, "command": ["sleep", "1800"],
                               "cpu": 32, "memory": 64, "essential": True}],
        tags=[{"key": LABEL["Key"], "value": LABEL["Value"]}])["taskDefinition"]["taskDefinitionArn"]

    def _drop_taskdef(arn=taskdef):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_drop_taskdef, "ClientException"))

    image_id = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    on_profile = _host_role(ctx, iam, sts, "enabled")
    off_profile = _host_role(ctx, iam, sts, "disabled")
    on_id = _launch(ctx, ec2, image_id, on_profile, subnet, group, trunked)
    off_id = _launch(ctx, ec2, image_id, off_profile, subnet, group, plain)

    on_host = _registered(ctx, ecs, trunked, on_id)
    off_host = _registered(ctx, ecs, plain, off_id)
    on_attrs = {a["name"] for a in on_host["attributes"]}
    off_attrs = {a["name"] for a in off_host["attributes"]}
    assert "ecs.awsvpc-trunk-id" in on_attrs, f"the trunked host has no trunk attribute: {sorted(on_attrs)!r}"
    assert "ecs.awsvpc-trunk-id" not in off_attrs, (
        f"the host whose role disables trunking carries a trunk attribute: {sorted(off_attrs)!r}")

    on_started: list = []
    ctx.on_cleanup(lambda: _stop_every(ctx, ecs, trunked, list(on_started)))
    off_started: list = []
    ctx.on_cleanup(lambda: _stop_every(ctx, ecs, plain, list(off_started)))

    _fill(ctx, ecs, plain, off_host, taskdef, subnet, group, LIMIT_UNTRUNKED, off_started)
    held = _fill(ctx, ecs, trunked, on_host, taskdef, subnet, group, LIMIT_TRUNKED, on_started)

    # Stopping one task frees its slot, and the identical request is then placed on the host.
    ecs.stop_task(cluster=trunked, task=held[0], reason="free one slot")
    _poll(ctx, lambda: ecs.describe_tasks(cluster=trunked, tasks=[held[0]])["tasks"][0]["lastStatus"],
          lambda s: s == "STOPPED", budget_s=TASK_WAIT_S, what="the freed task STOPPED")
    again, refused = _place(ecs, trunked, taskdef, subnet, group, 1, "sim2real-past-limit", on_started)
    assert refused == [], f"the request was refused after a slot was freed: {refused!r}"
    assert [t["containerInstanceArn"] for t in again] == [on_host["containerInstanceArn"]], (
        f"expected the task on the trunked host, got {len(again)} task(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
