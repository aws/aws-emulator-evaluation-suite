"""service-registry-with-task-network-mode-none-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-registry-with-task-network-mode-none-rejected"
GROUP = "service-discovery"
SERVICES = ["ec2", "ecs", "servicediscovery"]

# An AWS-published Amazon Linux image, pinned by digest; no task of this check is started.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _namespace(ctx, sd, name: str) -> str:
    """An HTTP namespace, once its creating operation has succeeded."""
    op = sd.create_http_namespace(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["OperationId"]
    # The model bounds an operation id at 255 characters; it is an opaque token of letters,
    # digits and hyphens.
    assert re.fullmatch(r"[A-Za-z0-9-]{1,255}", op), f"CreateHttpNamespace returned OperationId {op!r}"
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    while True:
        operation = sd.get_operation(OperationId=op)["Operation"]
        if operation["Status"] in ("SUCCESS", "FAIL"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"namespace operation still {operation['Status']!r} after 180s")
        time.sleep(2)
    namespace_id = operation.get("Targets", {}).get("NAMESPACE", "")
    if namespace_id:
        ctx.on_cleanup(_teardown(lambda: sd.delete_namespace(Id=namespace_id), "NamespaceNotFound"))
    assert operation["Status"] == "SUCCESS", f"namespace creation ended {operation!r}"
    assert re.fullmatch(r"ns-[a-z0-9]{16}", namespace_id), f"the namespace id is {namespace_id!r}"
    return namespace_id


def _family(ctx, ecs, family: str, mode: str) -> str:
    arn = ecs.register_task_definition(
        family=family, networkMode=mode, requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 64, "essential": True}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: (ecs.deregister_task_definition(taskDefinition=arn),
                                      ecs.delete_task_definitions(taskDefinitions=[arn])),
                             "ClientException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/{re.escape(family)}:\d+",
        arn), f"RegisterTaskDefinition returned ARN {arn!r}"
    return arn


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Delete ``service`` and wait until ECS reports it INACTIVE or no longer knows it."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ServiceNotActiveException"):
            return
        raise
    deadline = time.monotonic() + 300.0
    while True:
        read = ecs.describe_services(cluster=cluster, services=[service])
        if read["failures"] or all(s["status"] == "INACTIVE" for s in read["services"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {read['services'][0]['status']!r} after 300s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a Cloud Map registry for a task definition with network mode none,
    while the same registry is accepted for an awsvpc revision and the none revision is accepted without one.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-discovery.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    name = ctx.unique_name("sim2real-xsvc-sdnone-")
    net = ctx.network()

    namespace_id = _namespace(ctx, sd, name)
    registry = sd.create_service(Name=name, NamespaceId=namespace_id,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Service"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=registry["Id"]), "ServiceNotFound"))
    assert re.fullmatch(r"srv-[a-z0-9]{16}", registry["Id"]), f"the registry id is {registry['Id']!r}"
    registry_arn = registry["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:servicediscovery:{re.escape(ctx.region)}:{ctx.account}:service/srv-[a-z0-9]{{16}}",
        registry_arn), f"the registry ARN has an unexpected form: {registry_arn!r}"

    group = ec2.create_security_group(
        GroupName=name, Description="sim2real service group, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned GroupId {group!r}"

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    isolated = _family(ctx, ecs, f"{name}-none", "none")
    vpc_mode = _family(ctx, ecs, f"{name}-awsvpc", "awsvpc")

    control = f"{name}-awsvpc"
    ctx.on_cleanup(lambda: _drop_service(ecs, name, control))
    accepted = ecs.create_service(
        cluster=name, serviceName=control, taskDefinition=vpc_mode, desiredCount=0, launchType="EC2",
        networkConfiguration={"awsvpcConfiguration": {"subnets": [net.subnet_ids[0]], "securityGroups": [group]}},
        serviceRegistries=[{"registryArn": registry_arn}],
    )["service"]
    assert accepted["serviceRegistries"] == [{"registryArn": registry_arn}], (
        f"the awsvpc service holds registries {accepted['serviceRegistries']!r}"
    )

    plain = f"{name}-plain"
    ctx.on_cleanup(lambda: _drop_service(ecs, name, plain))
    unregistered = ecs.create_service(
        cluster=name, serviceName=plain, taskDefinition=isolated, desiredCount=0, launchType="EC2",
    )["service"]
    assert unregistered["status"] == "ACTIVE", f"the none service without a registry is {unregistered['status']!r}"
    assert unregistered["serviceRegistries"] == [], (
        f"the none service holds registries {unregistered['serviceRegistries']!r}"
    )

    refused = f"{name}-registered"
    ctx.on_cleanup(lambda: _drop_service(ecs, name, refused))
    got = _refusal(lambda: ecs.create_service(
        cluster=name, serviceName=refused, taskDefinition=isolated, desiredCount=0, launchType="EC2",
        serviceRegistries=[{"registryArn": registry_arn}],
    ))
    assert got == (
        "InvalidParameterException",
        "The task definition must specify either 'awsvpc', 'host', or 'bridge' for networkMode "
        "when a value is specified for serviceRegistries. ",
    ), f"CreateService answered {got!r}"

    described = ecs.describe_services(cluster=name, services=[refused, control])
    found = {s["serviceName"]: s["status"] for s in described["services"]}
    missing = [f["reason"] for f in described["failures"]]
    assert found == {control: "ACTIVE"}, f"DescribeServices found {found!r}"
    assert missing == ["MISSING"], f"the refused service was reported as {described['failures']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
