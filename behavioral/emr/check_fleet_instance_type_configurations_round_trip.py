"""fleet-instance-type-configurations-round-trip."""

from __future__ import annotations

import ipaddress
import json
import time

from behavioral_harness import tags

CHECK = "fleet-instance-type-configurations-round-trip"
GROUP = "configurations"
SERVICES = ['emr']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A per-instance-type Configurations override set on one fleet spec round-trips on that spec
    only: a sibling spec with none declared carries none, and the cluster-level spark-defaults the
    override is layered under is not itself mutated.
    """
    params = _base(ctx)
    override = [{"Classification": "spark-defaults", "Properties": {"spark.executor.memory": "8G"}}]
    params["Instances"]["InstanceFleets"][1]["InstanceTypeConfigs"][0]["Configurations"] = override
    cluster_id = _launch(ctx, params)
    by_type = _fleets_by_type(ctx, cluster_id)
    assert sorted(by_type) == ["CORE", "MASTER"], f"expected MASTER and CORE fleets, got {sorted(by_type)!r}"
    core_spec = (by_type["CORE"][0].get("InstanceTypeSpecifications") or [{}])[0]
    master_spec = (by_type["MASTER"][0].get("InstanceTypeSpecifications") or [{}])[0]
    assert core_spec.get("Configurations") == override, (
        f"the CORE spec should carry the per-type override, got {core_spec.get('Configurations', '<absent>')!r}"
    )
    assert "Configurations" not in master_spec, (
        f"the MASTER spec declared no override, got {master_spec.get('Configurations')!r}"
    )
    cluster_sd = [c for c in ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Configurations"]
                  if c["Classification"] == "spark-defaults"]
    assert len(cluster_sd) == 1 and cluster_sd[0]["Properties"].get("spark.executor.memory") == "20G", (
        f"the cluster-level spark-defaults must not absorb the per-type override, got {cluster_sd!r}"
    )


# ===== plumbing =====

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: Measured on real AWS: a 1+1 m5.2xlarge fleet cluster launched its instances within ~1 min and
#: reached WAITING in ~4.5 min; three SparkPi steps finished within ~90 s. The tails are EC2 capacity.
_LAUNCH_DEADLINE_S = 600
_WAITING_DEADLINE_S = 1500
_STEPS_DEADLINE_S = 900

#: Cluster-level spark-defaults the CORE fleet's per-type override is layered under; the values
#: are arbitrary, only that they survive at the cluster level unmodified matters here.
SPARK_DEFAULTS = {
    "spark.dynamicAllocation.enabled": "false",
    "spark.sql.adaptive.enabled": "true",
    "spark.executor.memory": "20G",
    "spark.yarn.executor.memoryOverhead": "3G",
    "spark.yarn.maxAppAttempts": "1",
    "spark.shuffle.service.enabled": "false",
    "spark.executor.instances": "425",
    "spark.executor.cores": "4",
    "spark.driver.memory": "60G",
    "spark.driver.maxResultSize": "60G",
    "spark.sql.autoBroadcastJoinThreshold": "-1",
    "spark.driver.cores": "8",
    "spark.sql.shuffle.partitions": "3000",
    "spark.speculation": "false",
}
APPLICATIONS = ("Spark", "Zeppelin", "Hadoop", "Pig")
#: Six instance types EMR offers on emr-5.36.1 in every region: one past the five-type fleet limit.
SIX_TYPES = ("m5.2xlarge", "m5.4xlarge", "m5a.2xlarge", "m4.2xlarge", "r5.2xlarge", "c5.4xlarge")

_EMR_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EC2_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"

# Tags at creation propagate to the EC2 instances EMR launches, so they stay identifiable by tag.
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_iam_delete(fn, attempts=8, delay_s=10.0) -> None:
    """An IAM delete, retrying DeleteConflict: IAM can still see a profile in use just after the
    cluster terminated. Bounded; the last failure raises rather than being swallowed."""
    from botocore.exceptions import ClientError

    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                return
            if code != "DeleteConflict" or i == attempts - 1:
                raise
            time.sleep(delay_s)


def _service_role(ctx) -> str:
    """An EMR service role under a unique name, teardown registered right after each create."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name)))
    iam.attach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)))
    return name


def _instance_profile(ctx) -> str:
    """The EC2 role plus an instance profile of the same name (RunJobFlow's JobFlowRole is a
    PROFILE name). LIFO teardown yields the only order IAM accepts."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-ec2-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name)))
    iam.attach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)))
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)))
    return name


def _az_offering(ctx) -> str:
    """An availability zone this region offers INSTANCE_TYPE in. Derived, not pinned."""
    ec2 = ctx.client("ec2")
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones()["AvailabilityZones"]
             if z.get("State", "available") == "available"
             and z.get("ZoneType", "availability-zone") == "availability-zone"
             and z.get("OptInStatus", "opt-in-not-required") == "opt-in-not-required"]
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]},
                     {"Name": "location", "Values": zones}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(z for z in zones if z in offered)
    assert usable, f"no AZ in {sorted(zones)!r} offers {INSTANCE_TYPE}: AZs offering it {sorted(offered)!r}"
    return usable[0]


def _vpc(ctx) -> tuple[str, str]:
    """A VPC of our own, DNS-enabled with an internet gateway attached: the NAT gateway's public
    subnet sits in it, so the EMR cluster's own subnet never depends on the account's default VPC."""
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.192.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": MANAGED_TAGS}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": MANAGED_TAGS}]
    )["InternetGateway"]["InternetGatewayId"]
    # LIFO: the detach registered last runs first, so the gateway is detached before its own
    # delete, and both run before the VPC's, which refuses to go while the gateway is attached.
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id)))
    ctx.on_cleanup(lambda: _retry_ec2_delete(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    return vpc_id, igw_id


def _public_subnet(ctx, vpc_id: str, igw_id: str, az: str) -> str:
    """A subnet of our own in az, routed to the internet gateway, to host the NAT gateway our own
    private subnet egresses through. The cluster itself never sits in it."""
    ec2 = ctx.client("ec2")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ec2, vpc_id), AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": MANAGED_TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": MANAGED_TAGS}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_route_table(RouteTableId=rt_id)))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.disassociate_route_table(AssociationId=assoc_id)))
    return subnet_id


def _retry_ec2_delete(fn, attempts=10, delay_s=5.0) -> None:
    """An EC2 delete, retrying DependencyViolation while a terminated instance's ENI drains.
    Bounded; the last failure raises rather than being swallowed."""
    from botocore.exceptions import ClientError

    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or i == attempts - 1:
                raise
            time.sleep(delay_s)


def _nat_gateway(ctx, public_subnet_id: str) -> str:
    """A NAT gateway in our own public subnet, so our private subnet reaches the EMR control
    plane without the cluster it hosts ever being reachable from the internet itself."""
    ec2 = ctx.client("ec2")
    alloc_id = ec2.allocate_address(
        Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": MANAGED_TAGS}]
    )["AllocationId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.release_address(AllocationId=alloc_id)))
    nat_id = ec2.create_nat_gateway(
        SubnetId=public_subnet_id, AllocationId=alloc_id,
        TagSpecifications=[{"ResourceType": "natgateway", "Tags": MANAGED_TAGS}],
    )["NatGateway"]["NatGatewayId"]
    ctx.on_cleanup(lambda: _delete_nat_gateway(ec2, nat_id))
    ec2.get_waiter("nat_gateway_available").wait(
        NatGatewayIds=[nat_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return nat_id


def _delete_nat_gateway(ec2, nat_id: str) -> None:
    """Delete the NAT gateway and poll to ``deleted``: the EIP behind it cannot be released, and
    the route table that points at it cannot go, while it is still deleting."""
    from botocore.exceptions import ClientError

    try:
        ec2.delete_nat_gateway(NatGatewayId=nat_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NatGatewayNotFound":
            raise
        return
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        gws = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
        if not gws or gws[0]["State"] == "deleted":
            return
        time.sleep(10.0)
    raise AssertionError(f"NAT gateway {nat_id} did not reach deleted within 300s")


def _free_cidr(ec2, vpc_id: str, prefix: int = 24) -> str:
    """A /prefix block inside vpc_id's own CIDR that overlaps no subnet already in it."""
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    used = [ipaddress.ip_network(s["CidrBlock"])
            for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]]
    for assoc in vpc["CidrBlockAssociationSet"]:
        block = ipaddress.ip_network(assoc["CidrBlock"])
        for candidate in block.subnets(new_prefix=prefix):
            if not any(candidate.overlaps(u) for u in used):
                return str(candidate)
    raise AssertionError(f"no free /{prefix} inside {vpc_id}'s own CIDR block(s): {vpc['CidrBlockAssociationSet']!r}")


def _private_subnet(ctx, vpc_id: str, az: str, nat_id: str) -> str:
    """A subnet of our own, routed only to nat_id: no route to any internet gateway, so the
    cluster it hosts is never directly reachable from, or itself reaches out through, the
    internet."""
    ec2 = ctx.client("ec2")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ec2, vpc_id), AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": MANAGED_TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": MANAGED_TAGS}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_route_table(RouteTableId=rt_id)))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat_id)
    assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.disassociate_route_table(AssociationId=assoc_id)))
    return subnet_id


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """RunJobFlow arguments for emr-5.36.1 with Spark/Zeppelin/Hadoop/Pig, one m5.2xlarge on-demand
    unit in each of a primary and a CORE instance fleet, a cluster-level spark-defaults classification,
    TERMINATE_AT_TASK_COMPLETION, and one concurrent step."""
    return {
        "Name": ctx.unique_name("sim2real-scn-emr-spark-"),
        "ReleaseLabel": RELEASE_LABEL,
        "Applications": [{"Name": n} for n in APPLICATIONS],
        "Instances": {
            "InstanceFleets": [_fleet("MasterInstanceFleet", "MASTER"),
                               _fleet("CoreInstanceFleet", "CORE")],
            "Ec2SubnetIds": [subnet_id],
            "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
        },
        "Configurations": [
            {"Classification": "spark", "Properties": {"maximizeResourceAllocation": "false"}},
            {"Classification": "spark-defaults", "Properties": dict(SPARK_DEFAULTS)},
        ],
        "ScaleDownBehavior": "TERMINATE_AT_TASK_COMPLETION",
        "StepConcurrencyLevel": 1,
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS,
        # Cost net: an abandoned keep-alive cluster self-terminates once idle.
        "AutoTerminationPolicy": {"IdleTimeout": 900},
    }


def _base(ctx) -> dict:
    """Roles, a VPC of our own with a private subnet reached only through a NAT gateway, and a
    managed security-group pair minted for this check, returned as RunJobFlow params. The groups
    matter even for a cluster terminated while STARTING: measured on real AWS, a cluster left
    STARTING for ~30 s made EMR create the account-default EMR-managed default security groups
    in its VPC, which nothing else tracks."""
    az = _az_offering(ctx)
    vpc_id, igw_id = _vpc(ctx)
    public_subnet_id = _public_subnet(ctx, vpc_id, igw_id, az)
    nat_id = _nat_gateway(ctx, public_subnet_id)
    private_subnet_id = _private_subnet(ctx, vpc_id, az, nat_id)
    params = _params(ctx, _service_role(ctx), _instance_profile(ctx), private_subnet_id)
    _managed_security_groups(ctx, params)
    return params


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> str:
    """Clear protection, terminate, poll to a terminal state. A cluster the AutoTerminationPolicy
    already shut down answers InvalidRequestException to both calls; any other failure raises."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    for fn in (lambda: emr.set_termination_protection(JobFlowIds=[cluster_id],
                                                      TerminationProtected=False),
               lambda: emr.terminate_job_flows(JobFlowIds=[cluster_id])):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or (
                _state(ctx, cluster_id) not in TERMINAL_STATES
            ):
                raise
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=850.0, interval_s=10.0,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, and
    register the terminate BEFORE the id is used anywhere."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            # public-exposure-subject: this VPC's internet gateway routes only the public subnet
            # that hosts the NAT gateway; the cluster launches into the private subnet, which has
            # no route to it, so the cluster itself is never internet-reachable.
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
            break
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "invalid instanceprofile" in msg or "throttl" in msg or "rate exceeded" in msg
            if not transient or time.monotonic() > deadline:
                raise
            time.sleep(2.0)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _rejected_code(ctx, params) -> str:
    """The code RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is torn down."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "throttl" in msg or "invalid instanceprofile" in msg
            if transient and time.monotonic() < deadline:
                time.sleep(2.0)
                continue
            return exc.response["Error"]["Code"]
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _fleets_by_type(ctx, cluster_id: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in ctx.client("emr").list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"]:
        out.setdefault(f["InstanceFleetType"], []).append(f)
    return out


def _subnet_vpc(ctx, subnet_id: str) -> str:
    return ctx.client("ec2").describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["VpcId"]


def _drop_security_groups(ctx, group_ids: list[str]) -> None:
    """Revoke every ingress rule on the groups (EMR adds mutual references, which block deletion),
    then delete them, retrying DependencyViolation while terminated instances' ENIs drain. Raises
    if a group is still present once the retry budget runs out."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    live = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": list(group_ids)}])["SecurityGroups"]
    for g in live:
        if g.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
    pending = [g["GroupId"] for g in live]
    deadline = time.monotonic() + 600.0
    while pending and time.monotonic() < deadline:
        for gid in list(pending):
            try:
                ec2.delete_security_group(GroupId=gid)
                pending.remove(gid)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    pending.remove(gid)
                elif code != "DependencyViolation":
                    raise
        if pending:
            time.sleep(10.0)
    if pending:
        raise AssertionError(f"security groups {pending} still present after 600s of deletes")


def _managed_security_groups(ctx, params) -> tuple[str, str]:
    """A primary/core security-group pair of our own, so EMR does not mint its account-default
    ElasticMapReduce-* groups in our VPC. The delete is registered BEFORE the cluster launches,
    so LIFO runs it after the cluster has terminated."""
    ec2 = ctx.client("ec2")
    vpc_id = _subnet_vpc(ctx, params["Instances"]["Ec2SubnetIds"][0])
    ids = []
    for role in ("primary", "core"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-emr-{role}-"),
            Description=f"EMR managed security group for {role} nodes", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": MANAGED_TAGS}])["GroupId"]
        ids.append(gid)
    ctx.on_cleanup(lambda: _drop_security_groups(ctx, ids))
    params["Instances"]["EmrManagedMasterSecurityGroup"] = ids[0]
    params["Instances"]["EmrManagedSlaveSecurityGroup"] = ids[1]
    return ids[0], ids[1]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
