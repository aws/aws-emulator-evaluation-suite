"""tgwc-ecs-service-subnet-update-moves-the-resolved-route-tables."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "tgwc-ecs-service-subnet-update-moves-the-resolved-route-tables"
GROUP = "ecs-network-derivation"
SERVICES = ["ec2", "ecs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating an ECS service's subnets moves which EC2 route tables its traffic resolves to: the
    old subnets' own tables are unaffected, the new ones now resolve, and the service's record
    tracks the change rather than caching the table set it was created with.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    tag = ctx.unique_name("sim2real-tgwc-ecli-")
    az1, az2 = _azs(ec2, 2)
    vpc = _vpc(ctx, ec2, "10.131.0.0/16", tag)
    old_subs = [_subnet(ctx, ec2, vpc, "10.131.0.0/20", az1, tag),
                _subnet(ctx, ec2, vpc, "10.131.16.0/20", az2, tag)]
    new_subs = [_subnet(ctx, ec2, vpc, "10.131.32.0/20", az1, tag),
                _subnet(ctx, ec2, vpc, "10.131.48.0/20", az2, tag)]
    old_rts = [_route_table(ctx, ec2, vpc, s, tag) for s in old_subs]
    new_rts = [_route_table(ctx, ec2, vpc, s, tag) for s in new_subs]
    _cluster(ctx, ecs, tag)
    taskdef = _task_def(ctx, ecs, tag)
    _service(ctx, ecs, tag, tag, taskdef, networkConfiguration={"awsvpcConfiguration": {
        "subnets": old_subs, "assignPublicIp": "DISABLED"}})

    resolved = sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": old_subs}])["RouteTables"])
    assert resolved == sorted(old_rts), (
        f"the service's created subnets resolve to {resolved!r}, expected {sorted(old_rts)!r}")

    ecs.update_service(cluster=tag, service=tag, networkConfiguration={"awsvpcConfiguration": {
        "subnets": new_subs, "assignPublicIp": "DISABLED"}})
    moved_subs = _poll(
        lambda: ecs.describe_services(cluster=tag, services=[tag])["services"][0][
            "networkConfiguration"]["awsvpcConfiguration"]["subnets"],
        lambda s: sorted(s) == sorted(new_subs), timeout_s=120.0, interval_s=3.0,
        description=f"service {tag} subnets move to {new_subs!r}")
    assert sorted(moved_subs) == sorted(new_subs), f"the updated service still lists {moved_subs!r}"

    moved = sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": new_subs}])["RouteTables"])
    assert moved == sorted(new_rts), (
        f"after the update, the service's subnets resolve to {moved!r}, expected {sorted(new_rts)!r}")
    assert moved != resolved, "the resolved table set must change along with the subnets"

    unmoved = sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": old_subs}])["RouteTables"])
    assert unmoved == sorted(old_rts), (
        f"the old subnets' own route tables must be unaffected by the service update: {unmoved!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending",
              "ClusterContainsServices", "ClusterContainsTasks", "UpdateInProgress")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; a failure that does not drain raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "was deleted" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}") from last


def _azs(ec2, n: int) -> list[str]:
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    assert len(zones) >= n, f"region has {len(zones)} available zones {zones!r}; need {n}"
    return sorted(zones)[:n]


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt),
                                         f"route table {rt}"))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(
            lambda: ec2.disassociate_route_table(AssociationId=assoc), f"association {assoc}"))
    return rt


def _task_def(ctx, ecs, family: str) -> str:
    """The two-container Fargate definition; logging omitted so no execution role is needed."""
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="2048", memory="4096", ephemeralStorage={"sizeInGiB": 21},
        containerDefinitions=[
            {"name": "Application", "image": "public.ecr.aws/nginx/nginx:1.30", "cpu": 0,
             "essential": True},
            {"name": "FireLensContainer", "cpu": 512, "memory": 512, "essential": True,
             "image": "public.ecr.aws/aws-observability/aws-for-fluent-bit:stable"},
        ])["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        _retry_delete(lambda: ecs.deregister_task_definition(taskDefinition=arn), f"taskdef {arn}")
        _retry_delete(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]), f"taskdef {arn}")

    ctx.on_cleanup(_drop)
    return arn


def _cluster(ctx, ecs, name: str) -> str:
    arn = ecs.create_cluster(clusterName=name, capacityProviders=["FARGATE", "FARGATE_SPOT"])[
        "cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ecs.delete_cluster(cluster=name), f"cluster {name}"))
    return arn


def _service(ctx, ecs, cluster: str, name: str, taskdef: str, **extra) -> dict:
    svc = ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=taskdef,
                             desiredCount=0, launchType="FARGATE", platformVersion="1.4.0",
                             **extra)["service"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ecs.delete_service(cluster=cluster, service=name, force=True), f"service {name}"))
    return svc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
