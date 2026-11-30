"""w22n-inventory-aggregate-counts-2022-nodes-and-drops-a-terminated-node."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-inventory-aggregate-counts-2022-nodes-and-drops-a-terminated-node"
GROUP = "managed-node-derivation"
SERVICES = ["ec2", "ssm"]

#: Termination propagation into SSM. Measured: the node left DescribeInstanceInformation within
#: 21 s of TerminateInstances and its inventory record flipped to Terminated within 31 s.
_DROP_DEADLINE_S = 300


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A PlatformName count aggregator, scoped to this run's fleet, reports one 2022 node and one
    2019 node, and a BeginWith filter selects only the 2022 node. Terminating the 2019 node drops
    it from the aggregate while its inventory record survives as `InstanceStatus: Terminated`.
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    roles = ("windows-2022-full", "windows-2019-full")
    fleet = _launch_fleet(ctx, roles)
    ids = fleet["ids"]
    _wait_registered(ssm, ids.values())
    scope = [{"Key": "AWS:InstanceInformation.InstanceId", "Values": list(ids.values()),
              "Type": "Equal"}]

    def _aggregate():
        ents = ssm.get_inventory(
            Filters=scope,
            Aggregators=[{"Expression": "AWS:InstanceInformation.PlatformName"}],
        )["Entities"]
        rows = [row for e in ents
                for row in e["Data"].get("AWS:InstanceInformation", {}).get("Content", [])]
        return {row["PlatformName"]: int(row["Count"]) for row in rows}

    def _records():
        out = {}
        kwargs = {"Filters": scope}
        while True:
            page = ssm.get_inventory(**kwargs)
            for e in page["Entities"]:
                content = e["Data"].get("AWS:InstanceInformation", {}).get("Content", [])
                out[e["Id"]] = content[0] if content else {}
            if not page.get("NextToken"):
                return out
            kwargs["NextToken"] = page["NextToken"]

    want = {"Microsoft Windows Server 2022 Datacenter": 1,
            "Microsoft Windows Server 2019 Datacenter": 1}
    # The inventory projection trails registration by seconds; poll to the expected aggregate.
    agg = _poll(_aggregate, lambda a: a == want, timeout_s=_DROP_DEADLINE_S,
                what="the PlatformName aggregate over the fleet")
    assert agg == want, agg

    begin = ssm.get_inventory(Filters=scope + [
        {"Key": "AWS:InstanceInformation.PlatformName",
         "Values": ["Microsoft Windows Server 2022"], "Type": "BeginWith"}])["Entities"]
    assert [e["Id"] for e in begin] == [ids["windows-2022-full"]], (
        f"a BeginWith 'Microsoft Windows Server 2022' filter must select only the 2022 node, got "
        f"{[e['Id'] for e in begin]!r}"
    )

    records = _records()
    assert {iid: r.get("InstanceStatus") for iid, r in records.items()} == {
        iid: "Active" for iid in ids.values()}, records

    # --- terminate the 2019 node; the count by platform must drop it --------
    gone = ids["windows-2019-full"]
    ec2.terminate_instances(InstanceIds=[gone])
    after = _poll(
        lambda: (_aggregate(), _records().get(gone, {}), sorted(_node_infos(ssm, ids.values()))),
        lambda t: (t[0] == {"Microsoft Windows Server 2022 Datacenter": 1}
                   and t[1].get("InstanceStatus") == "Terminated"
                   and t[2] == [ids["windows-2022-full"]]),
        timeout_s=_DROP_DEADLINE_S,
        what=f"terminated node {gone} leaving the aggregate and the managed-node list",
    )
    agg_after, record, listed = after
    assert agg_after == {"Microsoft Windows Server 2022 Datacenter": 1}, agg_after
    assert listed == [ids["windows-2022-full"]], listed
    # The record survives: an entity count would still say 2.
    assert gone in _records(), "the terminated node's inventory record must survive"
    assert record.get("InstanceStatus") == "Terminated", record
    # Deliberately NOT asserted: whether the Terminated record still carries PlatformName. Real AWS
    # strips it eventually (old records read PlatformName None) but kept it on a record seconds old,
    # so the aggregate's exclusion is keyed on the status, and that is what is graded above.


# The fleet helpers below: an own VPC with an internet route (the agent
# must reach the SSM endpoints to register), an instance profile granting only
# AmazonSSMManagedInstanceCore, and a termination registered right after each launch.
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"

#: The public AMI aliases each fleet member boots. Resolved at run time, never pinned: an AMI id is a
#: per-region, per-month value, while the alias is the stable name AWS publishes.
_AMI_PARAMS = {
    "windows-2022-full": "/aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base",
    "windows-2022-core": "/aws/service/ami-windows-latest/Windows_Server-2022-English-Core-Base",
    "windows-2019-full": "/aws/service/ami-windows-latest/Windows_Server-2019-English-Full-Base",
    "amazon-linux-2023": "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
}
_WINDOWS_TYPE = "t3.medium"
_LINUX_TYPE = "t3.micro"

#: Agent registration after launch. Measured on real AWS: Windows Server 2022 registered in about
#: 70 s, 2019 in about 150 s. Declared above 300 s so the suite's per-check budget is lifted; a node
#: that never registers is a FAIL.
_REGISTER_DEADLINE_S = 900

_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")


def _is_windows_2022(info) -> bool:
    """The task's own predicate, from its reference solution's JMESPath:
    PlatformType == 'Windows' && contains(PlatformName, '2022')."""
    return info.get("PlatformType") == "Windows" and "2022" in (info.get("PlatformName") or "")


def _error_code(fn):
    """Call fn(); return its botocore error code. An unexpected SUCCESS raises, because an
    emulator ACCEPTING input real AWS refuses is the strongest signal available."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _poll(probe, predicate, timeout_s, interval_s=10.0, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(interval_s)


def _call_with_retry(fn, codes=_THROTTLE, retries=30, delay=5.0):
    """Retry one SPECIFIC refusal (throttling, or a fresh instance profile RunInstances cannot yet
    resolve), bounded."""
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if exc.response.get("Error", {}).get("Code") in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _retry_delete(fn, codes=("DependencyViolation", "InvalidParameterValue", "DeleteConflict"),
                  attempts=30, delay=10.0):
    """Deletes that only succeed once a reference is released: retry, then raise the last
    failure."""
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            code = exc.response.get("Error", {}).get("Code", "")
            if code.endswith(".NotFound") or code in ("NoSuchEntity", "InvalidGroup.NotFound"):
                return None
            if code in codes and attempt < attempts - 1:
                time.sleep(delay)
                continue
            break
    raise RuntimeError(f"delete failed: {last}")


def _tag_spec(ctx, tok, resource_types, role=None):
    """The `sim2real` tag value scopes every server-side tag filter to this run."""
    tags_ = [{"Key": "Name", "Value": f"{tok}-{role}" if role else tok},
             {"Key": "sim2real", "Value": tok}]
    if role:
        tags_.append({"Key": "fleet-role", "Value": role})
    return [{"ResourceType": rt, "Tags": list(tags_)} for rt in resource_types]


def _usable_az(ec2, instance_types):
    """An available AZ offering every instance type the fleet uses. A hardcoded AZ name is a
    different physical zone in another account."""
    offered = None
    for itype in instance_types:
        here = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        offered = here if offered is None else offered & here
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = sorted((offered or set()) & available)
    assert usable, (
        f"no available AZ offers all of {instance_types!r}; offered {sorted(offered or ())!r}, "
        f"available {sorted(available)!r}"
    )
    return usable[0]


def _public_network(ctx, ec2, az, tok):
    """VPC, public subnet, internet route and an ingress-free security group, all created here: the
    SSM agent must reach the SSM endpoints to register, and an ambient default VPC is account
    configuration this check must not depend on."""
    vpc = ec2.create_vpc(
        CidrBlock="10.88.0.0/16", TagSpecifications=_tag_spec(ctx, tok, ("vpc",)),
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec(ctx, tok, ("internet-gateway",)),
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_internet_gateway(
        InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.detach_internet_gateway(
        InternetGatewayId=igw, VpcId=vpc)))

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.88.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tag_spec(ctx, tok, ("subnet",)),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tag_spec(ctx, tok, ("route-table",)),
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=table)))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.disassociate_route_table(
        AssociationId=assoc)))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-w22n-sg-"), Description="sim2real w22n managed nodes",
        VpcId=vpc, TagSpecifications=_tag_spec(ctx, tok, ("security-group",)),
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=group)))
    return {"vpc_id": vpc, "subnet_id": subnet, "group_id": group}


def _ssm_instance_profile(ctx, iam, tok):
    """An instance profile granting only AmazonSSMManagedInstanceCore, torn down in the order IAM
    requires (a role still held by a profile cannot be deleted)."""
    name = ctx.unique_name("sim2real-w22n-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Description="sim2real w22n managed-node role",
                    Tags=[{"Key": "sim2real", "Value": tok}])

    def _drop_role():
        _retry_delete(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY))
        _retry_delete(lambda: iam.delete_role(RoleName=name))
    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)

    profile = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": tok}]
    )["InstanceProfile"]

    def _drop_profile():
        _retry_delete(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name))
        _retry_delete(lambda: iam.delete_instance_profile(InstanceProfileName=name))
    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return {"name": name, "arn": profile["Arn"]}


def _terminate_and_wait(ec2, instance_id, timeout_s=600):
    """Terminate and wait until the instance is `terminated`, so the network and the instance
    profile it references can then be deleted."""
    try:
        _call_with_retry(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidInstanceID.NotFound":
            raise RuntimeError(f"terminate {instance_id}: {exc}") from exc
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        states = [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]
        ]
        if all(s == "terminated" for s in states):
            return
        time.sleep(10)
    raise RuntimeError(f"{instance_id} did not reach terminated within {timeout_s}s")


def _launch_fleet(ctx, roles, *, without_profile=()):
    """Mint the estate: a network, an SSM instance profile, and one instance per role.

    `roles` names keys of _AMI_PARAMS. A role in `without_profile` boots with NO instance profile,
    so its agent cannot register. Returns {"tok", "ids": {role: instance-id}, "ami": {role: ami},
    "profile", "net"}.
    """
    ec2, ssm, iam = ctx.client("ec2"), ctx.client("ssm"), ctx.client("iam")
    tok = ctx.unique_name("sim2real-w22n-")
    types = sorted({_LINUX_TYPE if r.startswith("amazon-linux") else _WINDOWS_TYPE for r in roles})
    az = _usable_az(ec2, types)
    amis = {}
    for role in roles:
        ami = ssm.get_parameter(Name=_AMI_PARAMS[role])["Parameter"]["Value"]
        image = ec2.describe_images(ImageIds=[ami])["Images"][0]
        want = None if role.startswith("amazon-linux") else "windows"
        assert image.get("Platform") == want, (
            f"{_AMI_PARAMS[role]} must resolve to a {want or 'Linux'} image; {ami} reports "
            f"Platform={image.get('Platform')!r} Name={image.get('Name')!r}"
        )
        amis[role] = ami
    net = _public_network(ctx, ec2, az, tok)
    profile = _ssm_instance_profile(ctx, iam, tok)
    ids = {}
    for role in roles:
        kwargs = dict(
            ImageId=amis[role],
            InstanceType=_LINUX_TYPE if role.startswith("amazon-linux") else _WINDOWS_TYPE,
            MinCount=1, MaxCount=1,
            SubnetId=net["subnet_id"], SecurityGroupIds=[net["group_id"]],
            TagSpecifications=_tag_spec(ctx, tok, ("instance", "volume"), role=role),
        )
        if role not in without_profile:
            kwargs["IamInstanceProfile"] = {"Name": profile["name"]}
        reservation = _call_with_retry(
            lambda kw=kwargs: ec2.run_instances(**kw),
            # A brand-new instance profile is not immediately resolvable by RunInstances.
            codes=_THROTTLE + ("InvalidParameterValue",), retries=30, delay=5.0,
        )
        iid = reservation["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda i=iid: _terminate_and_wait(ec2, i))
        ids[role] = iid
    return {"tok": tok, "ids": ids, "ami": amis, "profile": profile, "net": net}


def _node_infos(ssm, instance_ids):
    """{instance-id: InstanceInformation} for the given ids, server-side filtered and paginated."""
    out = {}
    for page in ssm.get_paginator("describe_instance_information").paginate(
        Filters=[{"Key": "InstanceIds", "Values": list(instance_ids)}]
    ):
        for info in page["InstanceInformationList"]:
            out[info["InstanceId"]] = info
    return out


def _wait_registered(ssm, instance_ids, what="the fleet"):
    """Poll until every id is a managed node with PingStatus Online. Never slept for."""
    want = set(instance_ids)
    infos = _poll(
        lambda: _node_infos(ssm, want),
        lambda got: set(got) == want and all(i.get("PingStatus") == "Online"
                                             for i in got.values()),
        timeout_s=_REGISTER_DEADLINE_S, interval_s=10.0,
        what=f"{what} ({sorted(want)}) registering as Online managed nodes",
    )
    return infos


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
