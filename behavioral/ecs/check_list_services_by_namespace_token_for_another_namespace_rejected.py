"""list-services-by-namespace-token-for-another-namespace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-services-by-namespace-token-for-another-namespace-rejected"
GROUP = "pagination"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; no service here ever starts a task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_FILTER_CHANGED = (
    "Pagination token exception in operation 'ListEcsServices': "
    "filter parameters changed in the request"
)


def _undo(fn, *missing: str):
    """A cleanup for ``fn`` that treats only ``missing`` codes as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` must raise; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call was expected to be refused, but it returned a page")


def _until(ctx, probe, ready, label: str):
    """Poll ``probe`` until ``ready`` accepts its value, within what is left of the budget."""
    window = 180.0
    stop = time.monotonic() + window
    remaining = ctx.time_left()
    if remaining is not None:
        stop = min(stop, time.monotonic() + max(5.0, remaining - 30.0))
    while True:
        got = probe()
        if ready(got):
            return got
        if time.monotonic() >= stop:
            raise AssertionError(f"timed out waiting for {label}")
        time.sleep(2)


def _namespace(ctx, sd) -> str:
    """A fresh HTTP namespace, deleted at the end; returns its ARN."""
    name = ctx.unique_name("sim2real-ns-token-")
    op_id = sd.create_http_namespace(
        Name=name, Tags=[{"Key": "sim2real", "Value": "ns-token"}]
    )["OperationId"]
    op = _until(
        ctx,
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        "the namespace to be created",
    )
    assert op["Status"] == "SUCCESS", f"CreateHttpNamespace finished {op['Status']!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_undo(lambda: sd.delete_namespace(Id=ns_id), "NamespaceNotFound"))
    arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]
    assert arn == f"arn:aws:servicediscovery:{ctx.region}:{ctx.account}:namespace/{ns_id}", (
        "the namespace ARN is not namespace/<id> in this account and Region"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListServicesByNamespace nextToken is bound to the namespace it was issued for: sent with
    another namespace it is refused with InvalidParameterException, while the same token with its
    own namespace still returns the remaining service.
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    sd = ctx.client("servicediscovery")
    label = [{"Key": "sim2real", "Value": "ns-token"}]

    vpc = ec2.create_vpc(
        CidrBlock="10.84.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.84.8.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    group = ec2.create_security_group(
        VpcId=vpc, GroupName=ctx.unique_name("sim2real-ns-token-"),
        Description="no ingress rules",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))

    home = _namespace(ctx, sd)
    other = _namespace(ctx, sd)

    cluster_name = ctx.unique_name("sim2real-ns-token-")
    cluster = ecs.create_cluster(
        clusterName=cluster_name,
        tags=[{"key": "sim2real", "value": "ns-token"}],
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_undo(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    assert cluster == f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{cluster_name}", (
        "CreateCluster returned a cluster ARN not of the form arn:aws:ecs:<region>:<account>:cluster/<name>"
    )

    family = ctx.unique_name("sim2real-ns-token-")
    revision = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        containerDefinitions=[{
            "name": "api", "image": _IMAGE, "essential": True, "command": ["sleep", "120"],
            "portMappings": [{"name": "api", "containerPort": 9000, "protocol": "tcp"}],
        }],
        tags=[{"key": "sim2real", "value": "ns-token"}],
    )["taskDefinition"]
    assert revision["family"] == family and revision["revision"] == 1, (
        f"a new family registered revision {revision['revision']!r}, expected 1"
    )
    td_arn = revision["taskDefinitionArn"]

    def _drop_revision(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_revision)

    members = set()
    for _ in range(2):
        svc_name = ctx.unique_name("sim2real-ns-token-svc-")
        svc = ecs.create_service(
            cluster=cluster,
            serviceName=svc_name,
            taskDefinition=td_arn,
            desiredCount=0,
            launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "DISABLED",
            }},
            serviceConnectConfiguration={"enabled": True, "namespace": home},
            tags=[{"key": "sim2real", "value": "ns-token"}],
        )["service"]
        arn = svc["serviceArn"]

        def _retire(a=arn) -> None:
            try:
                ecs.delete_service(cluster=cluster, service=a, force=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ServiceNotFoundException":
                    raise
                return
            ecs.get_waiter("services_inactive").wait(
                cluster=cluster, services=[a], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
            )

        ctx.on_cleanup(_retire)
        assert arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:service/{cluster_name}/{svc_name}", (
            "CreateService returned a service ARN not of the form "
            "arn:aws:ecs:<region>:<account>:service/<cluster>/<name>"
        )
        assert svc["status"] == "ACTIVE", f"a new service reported status {svc['status']!r}"
        members.add(arn)

    _until(
        ctx,
        lambda: set(ecs.list_services_by_namespace(namespace=home)["serviceArns"]),
        lambda listed: members <= listed,
        "both services to list in their namespace",
    )

    page = ecs.list_services_by_namespace(namespace=home, maxResults=1)
    token = page.get("nextToken")
    assert token and len(page["serviceArns"]) == 1, (
        f"the first page of 1 held {len(page['serviceArns'])} services and "
        f"{'a' if token else 'no'} nextToken"
    )

    got = _refusal(
        lambda: ecs.list_services_by_namespace(namespace=other, maxResults=1, nextToken=token)
    )
    assert got == ("InvalidParameterException", _FILTER_CHANGED), (
        f"a token sent with another namespace was answered {got!r}"
    )

    unfiltered = ecs.list_services_by_namespace(namespace=other)
    assert unfiltered["serviceArns"] == [], (
        f"the other namespace lists {len(unfiltered['serviceArns'])} services, expected none"
    )

    rest = ecs.list_services_by_namespace(namespace=home, maxResults=1, nextToken=token)
    assert len(rest["serviceArns"]) == 1 and "nextToken" not in rest, (
        f"the token with its own namespace returned {len(rest['serviceArns'])} services and "
        f"{'a' if rest.get('nextToken') else 'no'} nextToken, expected the 1 remaining and none"
    )
    assert set(page["serviceArns"] + rest["serviceArns"]) == members, (
        "the two pages of the home namespace did not hold exactly its two services"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
