"""ec2mr-inv2-an-instance-without-a-public-ip-omits-the-key-rather-than-nulling-it."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-an-instance-without-a-public-ip-omits-the-key-rather-than-nulling-it"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

_SSH_OPEN = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": "203.0.113.0/24"}]},)
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": ["203.0.113.0/24"]}]



@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance launched with no public IPv4 omits PublicIpAddress (not null, not empty).

    Its sibling in the same subnet and group has one, so only the sibling is SSH-reachable.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-p-")
    tag = stem + "-t"

    open_sg = _sg(ctx, region, stem + "-open22", _SSH_OPEN)
    _, pub_ids = _launch(ctx, region, tag, groups=[open_sg])
    _, priv_ids = _launch(ctx, region, tag, groups=[open_sg], public=False)
    pub, priv = pub_ids[0], priv_ids[0]

    # A public IP is assigned during `pending`, so poll for the ASSIGNMENT rather than asserting the
    # first read; polling on the absent one instead would gate the check on the thing it must observe.
    got = _poll_until(
        lambda: {i["InstanceId"]: i for i in _settling(e, InstanceIds=[pub, priv])},
        lambda m: len(m) == 2 and "PublicIpAddress" in m.get(pub, {}),
        timeout_s=180.0,
        description=f"{pub} reports a public IPv4 address",
    )

    public_ip = got[pub]["PublicIpAddress"]
    assert public_ip, (
        f"{pub!r} was launched with AssociatePublicIpAddress=True, but PublicIpAddress reads "
        f"{public_ip!r}"
    )
    octets = public_ip.split(".")
    assert len(octets) == 4 and all(o.isdigit() and 0 <= int(o) <= 255 for o in octets), (
        f"{pub!r} reports PublicIpAddress {public_ip!r}, which is not a dotted-quad IPv4 address"
    )
    assert not public_ip.startswith(("10.", "172.31.", "192.168.")), (
        f"{pub!r} reports {public_ip!r} as its PUBLIC address, but that is in private space — the "
        f"private address is reported separately as PrivateIpAddress"
    )
    assert got[pub]["PrivateIpAddress"] != public_ip, (
        f"{pub!r} reports the same address {public_ip!r} as both its public and private IPv4"
    )

    # The claim: absent, not null, not empty.
    assert "PublicIpAddress" not in got[priv], (
        f"{priv!r} was launched with AssociatePublicIpAddress=False, so DescribeInstances must OMIT "
        f"PublicIpAddress; it reports {got[priv].get('PublicIpAddress')!r}. An emulator that fills the "
        f"key flips this instance into the SSH-reachable answer"
    )
    assert got[priv]["PrivateIpAddress"], (
        f"{priv!r} reports no PrivateIpAddress either, so it is not merely missing its public one: "
        f"{got[priv]!r}"
    )
    assert [g["GroupId"] for g in got[priv]["SecurityGroups"]] == [open_sg], (
        f"{priv!r} must carry the SSH-open group so that the public-IP term is the only thing "
        f"excluding it; it carries "
        f"{[g.get('GroupId') for g in got[priv]['SecurityGroups']]!r}"
    )

    # The same omission holds inside the network interface, which is where the association actually
    # lives — an emulator can get one view right and the other wrong.
    nic_pub = got[pub]["NetworkInterfaces"][0]
    nic_priv = got[priv]["NetworkInterfaces"][0]
    assert "Association" in nic_pub, (
        f"{pub!r} has a public IP but its network interface reports no Association: {nic_pub!r}"
    )
    assert nic_pub["Association"].get("PublicIp") == public_ip, (
        f"{pub!r} reports PublicIpAddress {public_ip!r} at the instance level but "
        f"{nic_pub['Association'].get('PublicIp')!r} on its interface"
    )
    assert "Association" not in nic_priv, (
        f"{priv!r} has no public IP but its network interface reports an Association: "
        f"{nic_priv.get('Association')!r}"
    )

    # And the full derivation over both: exactly one of the two is SSH-reachable, and it is the one
    # with the address.
    matched_groups = {g["GroupId"] for g in e.describe_security_groups(
        Filters=_SSH_FILTERS)["SecurityGroups"]}
    assert open_sg in matched_groups, (
        f"the open group {open_sg!r} is not selected by the SSH filter triple, so the derivation "
        f"cannot run: matched {sorted(matched_groups)!r}"
    )
    reachable = sorted(i["InstanceId"] for i in _instances(e, Filters=[
        {"Name": "instance.group-id", "Values": [open_sg]},
        {"Name": "tag:sim2real-probe", "Values": [tag]}]) if "PublicIpAddress" in i)
    assert reachable == [pub], (
        f"the SSH-reachability derivation should yield only {pub!r}, it yielded {reachable!r}"
    )


def _poll_until(probe, predicate, *, timeout_s, interval_s=4.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _instances(e, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated.

    Falls back to a manual NextToken walk when botocore has no DescribeInstances paginator.
    """
    out: list[dict] = []
    if e.can_paginate("describe_instances"):
        for page in e.get_paginator("describe_instances").paginate(**kw):
            out.extend(i for r in page["Reservations"] for i in r["Instances"])
        return out
    token = None
    while True:
        resp = e.describe_instances(**({**kw, "NextToken": token} if token else kw))
        out.extend(i for r in resp["Reservations"] for i in r["Instances"])
        token = resp.get("NextToken")
        if not token:
            return out

def _settling(e, **kw) -> list[dict]:
    """``_instances``, returning [] while a just-launched id has not propagated yet.

    DescribeInstances raises InvalidInstanceID.NotFound for seconds after RunInstances returns.
    """
    try:
        return _instances(e, **kw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise

def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI; AMI ids are region-scoped and rotate."""
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _own_net(ctx, region: str, want="t3.micro") -> dict:
    """A VPC and one subnet this check creates in `region`, in an AZ that actually offers `want`.

    No internet gateway: a public IPv4 is still associated on request, yet nothing is reachable.
    """
    key = (id(ctx), region)
    if key in _NETS:
        return _NETS[key]
    e = ctx.client("ec2", region=region)
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    name = ctx.unique_name("sim2real-probe-net-")
    tags = [{"Key": "sim2real-probe", "Value": name}, {"Key": "Name", "Value": name}]
    vpc = e.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: e.delete_vpc(VpcId=vpc)))
    subnet = e.create_subnet(VpcId=vpc, CidrBlock="10.75.1.0/24", AvailabilityZone=usable[0],
                             TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: e.delete_subnet(SubnetId=subnet)))
    _NETS[key] = {"vpc": vpc, "subnet": subnet}
    return _NETS[key]


_NETS: dict = {}


def _delete_retrying(call, *, budget_s: float = 420.0) -> None:
    """One teardown delete, retried while terminated instances' interfaces drain; raises otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(10)

def _launch(ctx, region, tag, *, count=1, groups=None, public=True):
    """Launch `count` tagged t3.micro instances in `region`; returns (response, instance ids)."""
    e = ctx.client("ec2", region=region)
    subnet = _own_net(ctx, region)["subnet"]
    kw = {
        "ImageId": _ami(e),
        "InstanceType": "t3.micro",
        "MinCount": count,
        "MaxCount": count,
        "TagSpecifications": [{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real-probe", "Value": tag}, {"Key": "Name", "Value": tag}]}],
    }
    # The NetworkInterfaces form states the public-IPv4 association explicitly either way, so the
    # public and private launches differ in exactly that one field.
    nic = {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": bool(public)}
    if groups:
        nic["Groups"] = list(groups)
    kw["NetworkInterfaces"] = [nic]
    resp = e.run_instances(**kw)
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_net(ctx, region, ids))
    return resp, ids

def _terminate_net(ctx, region: str, ids: list[str]) -> None:
    """Terminate the instances; raises on any failure other than NotFound."""
    try:
        ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("InvalidInstanceID.NotFound",):
            raise RuntimeError(f"could not terminate {ids!r} in {region}: {exc}") from exc

def _sg(ctx, region: str, name: str, perms=()):
    """A security group in this check's own VPC, teardown registered before any ingress."""
    e = ctx.client("ec2", region=region)
    vpc = _own_net(ctx, region)["vpc"]
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """Delete a security group, retrying while a terminating instance's ENI still holds it.

    terminate_instances returns long before the ENI is released, so DependencyViolation is expected.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            if time.monotonic() >= end:
                raise RuntimeError(
                    f"could not delete security group {gid} in {region}: {exc}"
                ) from exc
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
