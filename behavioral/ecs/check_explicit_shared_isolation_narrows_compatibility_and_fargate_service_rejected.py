"""explicit-shared-isolation-narrows-compatibility-and-fargate-service-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-shared-isolation-narrows-compatibility-and-fargate-service-rejected"
GROUP = "task-definitions"
SERVICES = ["ecs"]

# AWS-published base image pinned by digest; every service here runs zero tasks.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_NOT_FARGATE = "Task definition does not support launch_type FARGATE."
_FARGATE_REFUSES = "Fargate compatible task definitions do not support trustedExecutionConfiguration"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire(ecs, arn: str):
    def undo() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn])["failures"]
        if failures:
            raise AssertionError(f"deleting the task definition failed: {failures!r}")

    return undo


def _drop_service(ecs, cluster: str, name: str):
    def undo() -> None:
        ecs.delete_service(cluster=cluster, service=name, force=True)
        deadline = time.monotonic() + 120
        while True:
            found = ecs.describe_services(cluster=cluster, services=[name])["services"]
            if not found or found[0]["status"] == "INACTIVE":
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"service still {found[0]['status']!r} after its delete")
            time.sleep(2)

    return undo


def _revisions(ecs, family: str) -> list[int]:
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
    arns = [a for page in pages for a in page["taskDefinitionArns"]]
    own = [a.rsplit("/", 1)[-1] for a in arns]
    return sorted(int(r.rsplit(":", 1)[1]) for r in own if r.rsplit(":", 1)[0] == family)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Omitting trustedExecutionConfiguration leaves a definition Fargate-compatible, but naming
    isolationMode SHARED narrows it to MANAGED_INSTANCES, so a Fargate service of it is refused.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_TrustedExecutionConfiguration.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.93.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"the VPC id is {vpc!r}, expected vpc-<hex>"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.93.4.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), (
        f"the subnet id is {subnet!r}, expected subnet-<hex>"
    )
    cluster = ctx.unique_name("sim2real-ecs-iso-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster),
                             "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecs-iso-")
    container = {"name": "app", "image": _IMAGE, "memory": 128, "essential": True}
    base = dict(family=family, containerDefinitions=[container], networkMode="awsvpc",
                cpu="256", memory="512", tags=[{"key": "sim2real", "value": CHECK}])

    plain = ecs.register_task_definition(requiresCompatibilities=["MANAGED_INSTANCES"],
                                         **base)["taskDefinition"]
    ctx.on_cleanup(_retire(ecs, plain["taskDefinitionArn"]))
    shared = ecs.register_task_definition(
        requiresCompatibilities=["MANAGED_INSTANCES"],
        trustedExecutionConfiguration={"isolationMode": "SHARED"}, **base,
    )["taskDefinition"]
    ctx.on_cleanup(_retire(ecs, shared["taskDefinitionArn"]))
    form = (rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:"
            rf"task-definition/{re.escape(family)}")
    for revision, registered in ((1, plain), (2, shared)):
        arn = registered["taskDefinitionArn"]
        assert re.fullmatch(f"{form}:{revision}", arn), (
            f"registration {revision} returned ARN {arn!r}, expected {form}:{revision}"
        )
    assert plain["taskDefinitionArn"] != shared["taskDefinitionArn"], (
        "the two registrations returned the same task definition ARN"
    )

    first = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    second = ecs.describe_task_definition(taskDefinition=f"{family}:2")["taskDefinition"]
    assert "trustedExecutionConfiguration" not in first, (
        f"revision 1 sent none, yet stores {first['trustedExecutionConfiguration']!r}"
    )
    assert set(first["compatibilities"]) == {"EC2", "MANAGED_INSTANCES", "FARGATE"}, (
        f"revision 1 derived {sorted(first['compatibilities'])!r}, expected EC2, "
        "MANAGED_INSTANCES and FARGATE"
    )
    assert second.get("trustedExecutionConfiguration") == {"isolationMode": "SHARED"}, (
        f"revision 2 stores {second.get('trustedExecutionConfiguration')!r}, expected SHARED"
    )
    assert second["compatibilities"] == ["MANAGED_INSTANCES"], (
        f"revision 2 derived {second['compatibilities']!r}, expected only MANAGED_INSTANCES"
    )

    refused_fargate = _refusal(lambda: ecs.register_task_definition(
        requiresCompatibilities=["FARGATE"],
        trustedExecutionConfiguration={"isolationMode": "SHARED"}, **base,
    ))
    assert refused_fargate == ("ClientException", _FARGATE_REFUSES), (
        f"a FARGATE-requiring definition naming SHARED gave {refused_fargate!r}, expected "
        f"ClientException {_FARGATE_REFUSES!r}"
    )
    deadline = time.monotonic() + 60
    while True:
        held = _revisions(ecs, family)
        if held == [1, 2] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert held == [1, 2], f"the family holds revisions {held!r} after the refusal, expected [1, 2]"

    service = ctx.unique_name("sim2real-ecs-iso-")
    network = {"awsvpcConfiguration": {"subnets": [subnet], "assignPublicIp": "DISABLED"}}
    request = dict(cluster=cluster, serviceName=service, desiredCount=0, launchType="FARGATE",
                   networkConfiguration=network)
    refused = _refusal(lambda: ecs.create_service(
        taskDefinition=shared["taskDefinitionArn"], **request
    ))
    assert refused == ("InvalidParameterException", _NOT_FARGATE), (
        f"a FARGATE service of the SHARED revision gave {refused!r}, expected "
        f"InvalidParameterException {_NOT_FARGATE!r}"
    )
    after = ecs.describe_services(cluster=cluster, services=[service])
    assert after["services"] == [] and [f["reason"] for f in after["failures"]] == ["MISSING"], (
        f"the refused service is visible: {len(after['services'])} service(s), "
        f"failures {[f['reason'] for f in after['failures']]!r}"
    )

    created = ecs.create_service(taskDefinition=plain["taskDefinitionArn"], **request)["service"]
    ctx.on_cleanup(_drop_service(ecs, cluster, service))
    deadline = time.monotonic() + 60
    while True:
        read = ecs.describe_services(cluster=cluster, services=[service])["services"]
        seen = [(s["status"], s["launchType"], s["taskDefinition"] == plain["taskDefinitionArn"])
                for s in read]
        if seen == [("ACTIVE", "FARGATE", True)] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == [("ACTIVE", "FARGATE", True)], (
        f"the FARGATE service reads (status, launchType, on revision 1) {seen!r}, expected "
        "one ACTIVE FARGATE service on revision 1"
    )
    assert created["desiredCount"] == 0, f"the service desires {created['desiredCount']!r} tasks"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
