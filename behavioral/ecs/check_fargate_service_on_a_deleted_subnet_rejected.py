"""fargate-service-on-a-deleted-subnet-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-service-on-a-deleted-subnet-rejected"
GROUP = "service"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-dead-subnet"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Fargate service whose networkConfiguration names a subnet that was deleted is refused
    with the subnet lookup error and creates nothing; the identical request on a live subnet of
    the same VPC creates the service with that subnet.
    """
    ecs, ec2 = ctx.client("ecs"), ctx.client("ec2")
    tok = ctx.unique_name("sim2real-ecsdsub-")
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_ec2_tags("vpc", tok))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_retrying(lambda: ec2.delete_vpc(VpcId=vpc), retry=("DependencyViolation",),
                             not_found=("InvalidVpcID.NotFound",)))
    live = _subnet(ctx, ec2, vpc, "10.71.0.0/24", tok)
    dead = _subnet(ctx, ec2, vpc, "10.71.1.0/24", tok)
    ec2.delete_subnet(SubnetId=dead)
    _cluster(ctx, ecs, tok)
    td = _fargate_definition(ctx, ecs, tok)

    def create(subnet: str) -> dict:
        return ecs.create_service(
            cluster=tok, serviceName=f"{tok}-svc", taskDefinition=td, desiredCount=0,
            launchType="FARGATE", tags=_TAGS,
            networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet],
                                                          "assignPublicIp": "DISABLED"}})["service"]

    ctx.on_cleanup(_retrying(lambda: ecs.delete_service(cluster=tok, service=f"{tok}-svc",
                                                        force=True),
                             not_found=("ServiceNotFoundException",)))
    got = _error(lambda: create(dead))
    expected = ("InvalidParameterException",
                f"Error retrieving subnet information for [{dead}]: The subnet ID '{dead}' does "
                f"not exist (ErrorCode: InvalidSubnetID.NotFound)")
    assert got == expected, f"a service on the deleted subnet: {got!r}, expected {expected!r}"
    assert ecs.list_services(cluster=tok)["serviceArns"] == [], "the refused create left a service"

    svc = create(live)
    read = ecs.describe_services(cluster=tok, services=[svc["serviceArn"]])["services"][0]
    assert (read["status"], read["networkConfiguration"]["awsvpcConfiguration"]["subnets"]) == (
        "ACTIVE", [live]), (
        f"the live-subnet control must be ACTIVE on that subnet, got "
        f"{(read['status'], read['networkConfiguration'])!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _retrying(undo, *, retry=(), not_found=(), timeout_s=420.0, interval_s=10.0):
    """A cleanup running undo(), retrying while a dependent drains; any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in retry or time.monotonic() >= deadline:
                    raise
            time.sleep(interval_s)

    return run_undo


def _ec2_tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ecs-dead-subnet"}]}]


def _subnet(ctx, ec2, vpc: str, cidr: str, tok: str) -> str:
    """A subnet with no route out; cleanup tolerates the one this check deletes itself."""
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr,
                            TagSpecifications=_ec2_tags("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retrying(lambda: ec2.delete_subnet(SubnetId=sub),
                             retry=("DependencyViolation",),
                             not_found=("InvalidSubnetID.NotFound",)))
    return sub


def _cluster(ctx, ecs, name: str) -> None:
    ecs.create_cluster(clusterName=name, tags=_TAGS)
    ctx.on_cleanup(_retrying(lambda: ecs.delete_cluster(cluster=name),
                             retry=("ClusterContainsServicesException",),
                             not_found=("ClusterNotFoundException",)))


def _fargate_definition(ctx, ecs, family: str) -> str:
    """A Fargate awsvpc 256/512 definition on a public image; a desired-0 service starts nothing."""
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256",
        memory="512", tags=_TAGS,
        containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True,
                               "portMappings": [{"containerPort": 80, "protocol": "tcp"}]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
