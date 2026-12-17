"""submit-ec2-job-definition-to-ecs-managed-instances-queue-rejected."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-ec2-job-definition-to-ecs-managed-instances-queue-rejected"
GROUP = "job-submission"
SERVICES = ["batch"]

_TAG = {"check": "ecs-mi-ec2-submit"}
_EC2_TAGS = [{"Key": "check", "Value": "ecs-mi-ec2-submit"}]
_REFUSAL = "Job Queue is attached to Compute Environment that can not run Jobs with capability EC2."
_NO_LAUNCH_WINDOW_S = 120.0
_RESOURCES = [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}]


def _deadline(ctx, wanted_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``wanted_s`` seconds, cut to the time the runner still allows."""
    left = ctx.time_left()
    span = wanted_s if left is None else max(floor_s, min(wanted_s, left - 20.0))
    return time.monotonic() + span


def _gone_ok(undo, *codes: str, message_has: str | None = None):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in codes and (message_has is None or message_has in err.get("Message", "")):
                return
            raise

    return run_undo


def _ce(bat, name: str):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _ce_settled(ctx, bat, name: str, wanted_s: float) -> dict:
    """Poll until the environment leaves CREATING/UPDATING; raise naming its last status."""
    end = _deadline(ctx, wanted_s)
    last = None
    while True:
        last = _ce(bat, name)
        if last is not None and last["status"] in ("VALID", "INVALID"):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"compute environment {name} never settled; last read {last!r}")
        time.sleep(2)


def _delete_ce(ctx, bat, ecs, name: str) -> None:
    """Disable, delete and wait until both the environment and its ECS cluster are gone."""
    ce = _ce(bat, name)
    if ce is None or ce["status"] == "DELETED":
        return
    cluster = ce.get("ecsClusterArn")
    if ce["state"] != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _ce_settled(ctx, bat, name, 300)
    bat.delete_compute_environment(computeEnvironment=name)
    end = _deadline(ctx, 420)
    while True:
        ce = _ce(bat, name)
        if ce is None or ce["status"] == "DELETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"compute environment {name} still {ce['status']!r} after its delete")
        time.sleep(2)
    if cluster:
        while True:
            live = [c for c in ecs.describe_clusters(clusters=[cluster])["clusters"]
                    if c["status"] != "INACTIVE"]
            if not live:
                return
            if time.monotonic() > end:
                raise AssertionError(f"backing ECS cluster still {live[0]['status']!r} after the delete")
            time.sleep(2)


def _own_subnet(ctx, ec2) -> tuple[str, str]:
    """A tagged /28 subnet and an ingress-free security group of this check in the run's VPC."""
    net = ctx.network()
    block = ipaddress.ip_network(net.cidr)
    tail = list(block.subnets(new_prefix=28))[-24:]
    subnet_id = None
    for cidr in tail[::3]:
        try:
            subnet_id = ec2.create_subnet(
                VpcId=net.vpc_id, CidrBlock=str(cidr), AvailabilityZone=net.availability_zones[0],
                TagSpecifications=[{"ResourceType": "subnet", "Tags": _EC2_TAGS}],
            )["Subnet"]["SubnetId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnet.Conflict":
                raise
    assert subnet_id is not None, f"every candidate /28 in {net.cidr} is taken"
    ctx.on_cleanup(_gone_ok(lambda s=subnet_id: _delete_net(ctx, ec2.delete_subnet, SubnetId=s),
                            "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id shape: {subnet_id!r}"
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name() + "-mi-sg", Description="batch managed instances",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _EC2_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda g=sg_id: _delete_net(ctx, ec2.delete_security_group, GroupId=g),
                            "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id shape: {sg_id!r}"
    return subnet_id, sg_id


def _delete_net(ctx, delete, **ident) -> None:
    """Delete a subnet or group, waiting out a DependencyViolation while ENIs drain."""
    end = _deadline(ctx, 180)
    pause = 2.0
    for _ in range(10):
        try:
            delete(**ident)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    delete(**ident)


def _role(ctx, iam, suffix: str, service: str, policy: dict) -> tuple[str, str]:
    name = ctx.unique_name() + suffix
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "check", "Value": "ecs-mi-ec2-submit"}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{name}", arn), f"role arn: {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                            "NoSuchEntity"))
    return name, arn


def _instance_profile(ctx, iam) -> tuple[str, str]:
    """An EC2 role carrying the container agent's actions inline, wrapped in an instance profile."""
    agent = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ecs:DiscoverPollEndpoint", "ecs:RegisterContainerInstance", "ecs:Poll",
        "ecs:StartTelemetrySession", "ecs:PutSystemLogEvents", "ecs:SubmitAttachmentStateChanges",
        "ecs:SubmitTaskStateChange"]}]}
    role_name, role_arn = _role(ctx, iam, "-mi-node", "ec2.amazonaws.com", agent)
    profile = ctx.unique_name() + "-mi-prof"
    arn = iam.create_instance_profile(InstanceProfileName=profile,
                                      Tags=[{"Key": "check", "Value": "ecs-mi-ec2-submit"}]
                                      )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda p=profile: iam.delete_instance_profile(InstanceProfileName=p),
                            "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:instance-profile/{profile}", arn), (
        f"instance profile arn: {arn!r}")
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role_name)
    ctx.on_cleanup(_gone_ok(lambda p=profile, r=role_name: iam.remove_role_from_instance_profile(
        InstanceProfileName=p, RoleName=r), "NoSuchEntity"))
    return arn, role_arn


def _infrastructure_role(ctx, iam, node_role_arn: str) -> str:
    """The role ECS assumes to launch the managed instances, with its EC2 actions inline."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate",
            "ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateTags", "ec2:DescribeInstances",
            "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates", "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeAvailabilityZones",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
            "ec2:DescribeCapacityReservations"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
    ]}
    return _role(ctx, iam, "-mi-infra", "ecs.amazonaws.com", policy)[1]


def _create_until_valid(ctx, bat, ecs, request: dict) -> tuple[dict, dict]:
    """Create the environment and wait until it settles VALID.

    ECS cannot assume an infrastructure role IAM has not yet propagated to it; that one reason
    is recreated under the same name a bounded number of times, anything else fails at once.
    """
    name = request["computeEnvironmentName"]
    registered = False
    # fixed-wait: IAM exposes no condition saying a new role is assumable by ecs.amazonaws.com
    time.sleep(10)
    for attempt in range(3):
        created = bat.create_compute_environment(**request)
        if not registered:
            ctx.on_cleanup(lambda n=name: _delete_ce(ctx, bat, ecs, n))
            registered = True
        ce = _ce_settled(ctx, bat, name, 600)
        reason = ce.get("statusReason") or ""
        if ce["status"] == "VALID" or "ServiceAccessDeniedException" not in reason or attempt == 2:
            return created, ce
        _delete_ce(ctx, bat, ecs, name)
    raise AssertionError(f"compute environment {name} never settled VALID")


def _queue(bat, name: str):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _queue_settled(ctx, bat, name: str, wanted_s: float) -> dict:
    end = _deadline(ctx, wanted_s)
    while True:
        last = _queue(bat, name)
        if last is not None and last["status"] in ("VALID", "INVALID"):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"job queue {name} never settled; last read {last!r}")
        time.sleep(2)


def _delete_queue(ctx, bat, name: str) -> None:
    """Disable, delete and wait until the queue reads gone, so its environment can follow."""
    q = _queue(bat, name)
    if q is None or q["status"] == "DELETED":
        return
    if q["state"] != "DISABLED":
        bat.update_job_queue(jobQueue=name, state="DISABLED")
    _queue_settled(ctx, bat, name, 300)
    bat.delete_job_queue(jobQueue=name)
    end = _deadline(ctx, 300)
    while True:
        q = _queue(bat, name)
        if q is None or q["status"] == "DELETED":
            return
        if time.monotonic() > end:
            raise AssertionError(f"job queue {name} still {q['status']!r} after its delete")
        time.sleep(2)


def _end_job(ctx, bat, job_id: str) -> None:
    """Terminate a job and wait until it reads FAILED or SUCCEEDED."""
    bat.terminate_job(jobId=job_id, reason="teardown")
    end = _deadline(ctx, 240)
    while True:
        jobs = bat.describe_jobs(jobs=[job_id])["jobs"]
        if not jobs or jobs[0]["status"] in ("FAILED", "SUCCEEDED"):
            return
        if time.monotonic() > end:
            raise AssertionError(f"job {job_id} still {jobs[0]['status']!r} after terminate")
        time.sleep(2)


def _submit_refused(ctx, bat, **request) -> tuple[str, str, int]:
    """(code, message, HTTP status) of a SubmitJob expected to be refused; an acceptance raises."""
    try:
        got = bat.submit_job(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    ctx.on_cleanup(lambda j=got["jobId"]: _end_job(ctx, bat, j))
    raise AssertionError(f"SubmitJob of an EC2 job definition was accepted as job {got['jobId']!r}")


def _named_jobs(bat, queue: str, pattern: str) -> list[dict]:
    pages = bat.get_paginator("list_jobs").paginate(
        jobQueue=queue, filters=[{"name": "JOB_NAME", "values": [pattern]}])
    return [j for page in pages for j in page["jobSummaryList"]]


def _container_instances(ecs, cluster: str) -> list[str]:
    pages = ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
    return [a for page in pages for a in page["containerInstanceArns"]]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue served only by ECS_MANAGED_INSTANCES refuses a job definition without platform
    capabilities (EC2), with or without containerOverrides, creating no job and no instance;
    a MANAGED_INSTANCES ecsProperties definition submitted to the same queue is accepted.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/ecs-managed-instances-job-definitions.html
    """
    bat = ctx.client("batch")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ecr = ctx.client("ecr")

    subnet_id, sg_id = _own_subnet(ctx, ec2)
    profile_arn, node_role_arn = _instance_profile(ctx, iam)
    infra_arn = _infrastructure_role(ctx, iam, node_role_arn)

    repo = ctx.unique_name() + "-mi-img"
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "check", "Value": "ecs-mi-ec2-submit"}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(_gone_ok(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                            "RepositoryNotFoundException"))
    assert repo_uri.endswith(f"/{repo}"), f"repositoryUri does not end in the repository name: {repo_uri!r}"
    image = f"{repo_uri}:v1"

    ce_name = ctx.unique_name() + "-mi-ce"
    _created, ce = _create_until_valid(ctx, bat, ecs, {
        "computeEnvironmentName": ce_name, "type": "MANAGED", "state": "ENABLED", "tags": _TAG,
        "computeResources": {
            "type": "ECS_MANAGED_INSTANCES",
            "maxvCpus": 4,
            "managedInstancesProvider": {
                "infrastructureRoleArn": infra_arn,
                "instanceLaunchTemplate": {
                    "ec2InstanceProfileArn": profile_arn,
                    "networkConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id]},
                },
            },
        },
    })
    assert ce["status"] == "VALID", f"environment settled {ce['status']!r}: {ce.get('statusReason')!r}"
    cluster = ce["ecsClusterArn"]

    queue_name = ctx.unique_name() + "-mi-q"
    queue_arn = bat.create_job_queue(
        jobQueueName=queue_name, state="ENABLED", priority=1, tags=_TAG,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce["computeEnvironmentArn"]}],
    )["jobQueueArn"]
    ctx.on_cleanup(lambda n=queue_name: _delete_queue(ctx, bat, n))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:job-queue/{re.escape(queue_name)}",
        queue_arn), f"job queue arn shape: {queue_arn!r}"
    q = _queue_settled(ctx, bat, queue_name, 300)
    assert q["status"] == "VALID", f"job queue settled {q['status']!r}: {q.get('statusReason')!r}"

    def_prefix = ctx.unique_name() + "-mi-jd"
    ec2_def = bat.register_job_definition(
        jobDefinitionName=f"{def_prefix}-ec2", type="container", tags=_TAG,
        containerProperties={"image": image, "command": ["echo", "ok"], "resourceRequirements": _RESOURCES},
    )
    ctx.on_cleanup(_gone_ok(lambda a=ec2_def["jobDefinitionArn"]: bat.deregister_job_definition(
        jobDefinition=a), "ClientException", message_has="does not exist"))
    described = bat.describe_job_definitions(jobDefinitions=[ec2_def["jobDefinitionArn"]])["jobDefinitions"]
    assert len(described) == 1 and "platformCapabilities" not in described[0], (
        f"the definition registered without platform capabilities reads back as {described!r}")

    jobs_prefix = ctx.unique_name() + "-mi-job"
    attempts = [
        {"jobName": f"{jobs_prefix}-bare"},
        {"jobName": f"{jobs_prefix}-over", "containerOverrides": {"command": ["echo", "override"]}},
    ]
    for extra in attempts:
        code, message, status = _submit_refused(
            ctx, bat, jobQueue=queue_name, jobDefinition=ec2_def["jobDefinitionArn"], **extra)
        assert (code, message) == ("ClientException", _REFUSAL), (
            f"{extra['jobName'][-4:]}: expected ClientException {_REFUSAL!r}, got {code!r} {message!r}")
        assert status == 400, f"refusal HTTP status was {status!r}, expected 400"

    # The environment is still ENABLED here; watch for a bounded window in which a scale-out from
    # an accepted job would surface, failing at the first job, instance or container instance seen.
    end = time.monotonic() + _NO_LAUNCH_WINDOW_S
    pause = 2.0
    while True:
        assert _named_jobs(bat, queue_name, f"{jobs_prefix}*") == [], "a refused submission created a job"
        launched = [i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]},
                     {"Name": "instance-state-name", "Values": ["pending", "running"]}])
            for r in page["Reservations"] for i in r["Instances"]]
        assert launched == [], f"{len(launched)} instance(s) launched in the environment's subnet"
        assert _container_instances(ecs, cluster) == [], "a refused submission launched a container instance"
        if time.monotonic() > end:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    # Hold placement so the accepted control job cannot launch an instance.
    bat.update_compute_environment(computeEnvironment=ce_name, state="DISABLED")
    ce = _ce_settled(ctx, bat, ce_name, 300)
    assert (ce["status"], ce["state"]) == ("VALID", "DISABLED"), f"disable settled as {ce!r}"

    code, message, status = _submit_refused(
        ctx, bat, jobQueue=queue_name, jobDefinition=ec2_def["jobDefinitionArn"],
        jobName=f"{jobs_prefix}-held")
    assert (code, message, status) == ("ClientException", _REFUSAL, 400), (
        f"on the disabled environment: got {code!r} {message!r} {status!r}")

    pull = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
        "logs:CreateLogStream", "logs:PutLogEvents"]}]}
    exec_arn = _role(ctx, iam, "-mi-exec", "ecs-tasks.amazonaws.com", pull)[1]
    mi_def = bat.register_job_definition(
        jobDefinitionName=f"{def_prefix}-mi", type="container", tags=_TAG,
        platformCapabilities=["MANAGED_INSTANCES"],
        ecsProperties={"taskProperties": [{"executionRoleArn": exec_arn, "containers": [{
            "name": "main", "image": image, "essential": True, "command": ["echo", "ok"],
            "resourceRequirements": _RESOURCES}]}]},
    )
    ctx.on_cleanup(_gone_ok(lambda a=mi_def["jobDefinitionArn"]: bat.deregister_job_definition(
        jobDefinition=a), "ClientException", message_has="does not exist"))
    control = bat.submit_job(jobName=f"{jobs_prefix}-ctl", jobQueue=queue_name,
                             jobDefinition=mi_def["jobDefinitionArn"])
    ctx.on_cleanup(lambda j=control["jobId"]: _end_job(ctx, bat, j))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", control["jobId"]), (
        f"job id shape: {control['jobId']!r}")

    end = _deadline(ctx, 120)
    while True:
        listed = _named_jobs(bat, queue_name, f"{jobs_prefix}*")
        if listed or time.monotonic() > end:
            break
        time.sleep(2)
    assert [j["jobName"] for j in listed] == [f"{jobs_prefix}-ctl"], (
        f"jobs on the queue: {[j['jobName'] for j in listed]!r}, expected only the control job")
    job = bat.describe_jobs(jobs=[control["jobId"]])["jobs"][0]
    assert (job["jobQueue"], job["jobDefinition"]) == (queue_arn, mi_def["jobDefinitionArn"]), (
        f"control job reads queue/definition {job['jobQueue']!r} {job['jobDefinition']!r}")
    assert job.get("platformCapabilities") == ["MANAGED_INSTANCES"], (
        f"control job platformCapabilities: {job.get('platformCapabilities')!r}")

    _end_job(ctx, bat, control["jobId"])
    final = bat.describe_jobs(jobs=[control["jobId"]])["jobs"][0]
    assert final["status"] == "FAILED", f"terminated control job ended {final['status']!r}"
    assert _container_instances(ecs, cluster) == [], "the disabled environment launched a container instance"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
