"""start-task-refuses-every-missing-container-instance-with-one-failure-each."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-task-refuses-every-missing-container-instance-with-one-failure-each"
GROUP = "task-placement"
SERVICES = ["ecs"]


def _policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonEC2ContainerServiceforEC2Role policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeTags",
                    "ecs:CreateCluster",
                    "ecs:DeregisterContainerInstance",
                    "ecs:DiscoverPollEndpoint",
                    "ecs:Poll",
                    "ecs:RegisterContainerInstance",
                    "ecs:StartTelemetrySession",
                    "ecs:UpdateContainerInstancesState",
                    "ecs:Submit*",
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "ecs:TagResource",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "ecs:CreateAction": [
                            "CreateCluster",
                            "RegisterContainerInstance"
                        ]
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ecs:ListTagsForResource"
                ],
                "Resource": [
                    "arn:aws:ecs:*:*:task/*/*",
                    "arn:aws:ecs:*:*:container-instance/*/*"
                ]
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn`` and treats only the resource's own ``gone`` codes as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2)


def _short_arn(ci_arn: str) -> str:
    """The container instance ARN without its cluster segment, the form ``failures[].arn`` carries."""
    head, _, rest = ci_arn.partition(":container-instance/")
    return f"{head}:container-instance/{rest.rsplit('/', 1)[-1]}"


_RUN_BUDGET_S = 1200


def _budget(ctx, ceiling: float) -> float:
    """``ceiling`` seconds, or less when the check's own time is running out."""
    ceiling = min(ceiling, _RUN_BUDGET_S)
    left = ctx.time_left()
    return ceiling if left is None else max(1.0, min(ceiling, left - 90))


def _delete_cluster(ecs, cluster: str) -> None:
    """Delete the cluster once ECS has let go of its instances and tasks."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code not in ("ClusterContainsContainerInstancesException", "ClusterContainsTasksException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _register_family(ctx, ecs, *, memory: int) -> str:
    family = ctx.unique_name("sim2real-fam-")
    arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{
            "name": "idle",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["sleep", "900"],
            "cpu": 32,
            "memory": memory,
            "essential": True,
        }],
        tags=[{"key": "sim2real", "value": "partial-batch"}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_undo(lambda a=arn: _drop_task_definition(ecs, a), "ClientException"))
    return arn


def _stop_and_settle(ecs, cluster: str, task_arns: list, budget_s: float) -> None:
    """Stop the tasks and wait until ECS reports every one STOPPED."""
    for arn in task_arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real done")
    if task_arns:
        _wait_for(
            lambda: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=task_arns)["tasks"]],
            lambda st: len(st) == len(task_arns) and all(s == "STOPPED" for s in st),
            budget_s=budget_s, what="tasks reach STOPPED",
        )


def _terminate(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(budget_s / 2))}
    )


def _delete_group(ec2, group_id: str) -> None:
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _deregister_if_active(ecs, cluster: str, ci_arn: str) -> None:
    found = ecs.describe_container_instances(cluster=cluster, containerInstances=[ci_arn])
    if any(c["status"] != "INACTIVE" for c in found["containerInstances"]):
        ecs.deregister_container_instance(cluster=cluster, containerInstance=ci_arn, force=True)


def _instance_profile(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-ecshost-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": "partial-batch"}])
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "AmazonEC2ContainerServiceforEC2Role"
    iam.put_role_policy(RoleName=name, PolicyName=policy,
                        PolicyDocument=_policy_document(ctx))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity"))
    profile = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return profile


def _join_hosts(ctx, ecs, cluster: str, how_many: int) -> list:
    """Launch ``how_many`` t3.micro hosts that join ``cluster``; their container instances, in launch order."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers t3.micro: {net.availability_zones!r}"
    subnet = net.subnets[zones[0]]
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ecshost-"), Description="sim2real ecs host, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "partial-batch"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))
    profile = _instance_profile(ctx, ctx.client("iam"))
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id")["Parameter"]["Value"]
    user_data = base64.b64encode(f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n".encode()).decode()
    instance_ids = []
    for _ in range(how_many):
        for attempt in range(10):
            try:
                launched = ec2.run_instances(
                    ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                    IamInstanceProfile={"Arn": profile}, SubnetId=subnet, SecurityGroupIds=[group],
                    UserData=user_data,
                    TagSpecifications=[{"ResourceType": "instance", "Tags": [
                        {"Key": "sim2real", "Value": "partial-batch"}, {"Key": "Name", "Value": cluster}]}],
                )
                break
            except ClientError as exc:
                # A new instance profile is refused until IAM has propagated it.
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 15))
        iid = launched["Instances"][0]["InstanceId"]
        instance_ids.append(iid)
        ctx.on_cleanup(_undo(lambda i=iid: _terminate(ec2, i, 300), "InvalidInstanceID.NotFound"))

    def registered():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        if not arns:
            return {}
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
        return {c["ec2InstanceId"]: c for c in found if c["status"] == "ACTIVE" and c["agentConnected"]}

    hosts = _wait_for(registered, lambda r: all(i in r for i in instance_ids),
                      budget_s=_budget(ctx, 420), what="hosts join the cluster")
    ordered = [hosts[i] for i in instance_ids]
    for ci in ordered:
        ctx.on_cleanup(lambda a=ci["containerInstanceArn"]: _deregister_if_active(ecs, cluster, a))
    return ordered


def _new_cluster(ctx, ecs) -> str:
    name = ctx.unique_name("sim2real-pb-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "partial-batch"}])
    ctx.on_cleanup(lambda: _delete_cluster(ecs, name))
    return name


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTask naming only container instances the cluster never had places nothing, still answers,
    and returns one MISSING failure per named instance, each naming that instance."""
    ecs = ctx.client("ecs")
    cluster = _new_cluster(ctx, ecs)
    host = _join_hosts(ctx, ecs, cluster, 1)[0]
    host_arn = host["containerInstanceArn"]
    family = _register_family(ctx, ecs, memory=128)

    control = ecs.start_task(cluster=cluster, taskDefinition=family, containerInstances=[host_arn],
                             startedBy="sim2real-control")
    started = [t["taskArn"] for t in control["tasks"]]
    for arn in started:
        ctx.on_cleanup(lambda a=arn: ecs.stop_task(cluster=cluster, task=a))
    assert control["failures"] == [], f"the registered instance refused the task: {control['failures']!r}"
    assert [t["containerInstanceArn"] for t in control["tasks"]] == [host_arn], (
        f"expected one task on the named instance, got {control['tasks']!r}")
    _stop_and_settle(ecs, cluster, started, _budget(ctx, 240))

    scope = host_arn.rsplit("/", 1)[0]
    ghosts = ["0badc0de-0000-4000-8000-00000000000a", "0badc0de-0000-4000-8000-00000000000b",
              "0badc0de-0000-4000-8000-00000000000c"]
    named = [ghosts[0], f"{scope}/{ghosts[1]}", ghosts[2]]
    refused = ecs.start_task(cluster=cluster, taskDefinition=family, containerInstances=named,
                             startedBy="sim2real-refused")
    for t in refused["tasks"]:
        ctx.on_cleanup(lambda a=t["taskArn"]: ecs.stop_task(cluster=cluster, task=a))
    assert refused["tasks"] == [], f"a task was placed on an instance the cluster never had: {refused['tasks']!r}"
    failures = refused["failures"]
    assert len(failures) == len(named), f"expected {len(named)} failures, one per instance, got {failures!r}"
    assert [f["reason"] for f in failures] == ["MISSING"] * len(named), f"expected MISSING for each, got {failures!r}"
    assert sorted(f["arn"] for f in failures) == sorted(_short_arn(f"{scope}/{g}") for g in ghosts), (
        f"each failure must name one requested instance by its ARN: {failures!r}")

    for status in ("RUNNING", "STOPPED"):
        listed = ecs.list_tasks(cluster=cluster, startedBy="sim2real-refused", desiredStatus=status)["taskArns"]
        assert listed == [], f"the refused call left {status} tasks behind: {listed!r}"
    kept = ecs.list_tasks(cluster=cluster, startedBy="sim2real-control", desiredStatus="STOPPED")["taskArns"]
    assert kept == started, f"the control task should list as STOPPED: expected {started!r}, got {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
