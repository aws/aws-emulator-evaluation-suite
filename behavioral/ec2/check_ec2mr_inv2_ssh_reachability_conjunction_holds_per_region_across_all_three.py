"""ec2mr-inv2-ssh-reachability-conjunction-holds-per-region-across-all-three."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-ssh-reachability-conjunction-holds-per-region-across-all-three"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

_SSH_OPEN = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": "203.0.113.0/24"}]},)
# Selects groups open on tcp/22 to 203.0.113.0/24.
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": ["203.0.113.0/24"]}]



@tags("axis:happy-path", "cap:c1", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """In each of three regions, SSH reachability (open tcp/22 group, attached, running, public IPv4)
    resolves to exactly that region's instance, excluding two in-region decoys that each fail one term.
    """
    tag = ctx.unique_name("sim2real-mri2-xr-")
    # The check's region plus two other commercial regions, sorted for a stable order.
    others = [r for r in ("us-east-1", "us-west-1", "us-west-2") if r != ctx.region][:2]
    regions = tuple(sorted([ctx.region, *others]))

    expected: dict[str, str] = {}
    groups: dict[str, str] = {}
    decoys: dict[str, list[str]] = {}
    launched: dict[str, list[str]] = {}

    # Every security group FIRST, so cleanup's LIFO pops their deletes LAST.
    closed_groups: dict[str, str] = {}
    for region in regions:
        groups[region] = _sg(ctx, region, f"{tag}-open-{region}", _SSH_OPEN)
        closed_groups[region] = _sg(ctx, region, f"{tag}-closed-{region}")

    # Then ONE terminate-everything net, registered BEFORE any launch so LIFO runs it FIRST and
    # every group delete afterwards finds no ENI holding it. One wave is bounded by the slowest
    # region's ENI release rather than by the sum across regions.
    ctx.on_cleanup(lambda: _terminate_all_net(ctx, launched))

    for region in regions:
        open_sg, closed_sg = groups[region], closed_groups[region]
        hit = _run(ctx, region, tag, groups=[open_sg])
        # Decoy 1 fails the group term; decoy 2 fails the public-IP term. Both are in-region, so a
        # per-region answer that includes them is a within-region defect, not a cross-region leak.
        d_group = _run(ctx, region, tag, groups=[closed_sg])
        d_nopub = _run(ctx, region, tag, groups=[open_sg], public=False)
        launched[region] = hit + d_group + d_nopub
        expected[region] = hit[0]
        decoys[region] = [d_group[0], d_nopub[0]]

    all_expected = set(expected.values())
    all_decoys = {i for v in decoys.values() for i in v}
    assert len(all_expected) == len(regions), f"expected ids collided: {expected!r}"
    assert not (all_expected & all_decoys), (
        f"an expected id is also a decoy id: {sorted(all_expected & all_decoys)!r}"
    )

    tag_flt = [{"Name": "tag:sim2real-probe", "Values": [tag]}]

    for region in regions:
        e = ctx.client("ec2", region=region)
        want = expected[region]
        local = set([want] + decoys[region])

        # Term 1: the open group is selected and the closed one is not.
        open_here = {g["GroupId"] for g in e.describe_security_groups(
            Filters=_SSH_FILTERS)["SecurityGroups"]}
        assert groups[region] in open_here, (
            f"{region}: the open group {groups[region]!r} is not selected by the SSH filter triple; "
            f"selected {sorted(open_here)!r}"
        )
        for other in regions:
            if other != region:
                assert groups[other] not in open_here, (
                    f"{region}: a {region} client selected {other}'s security group "
                    f"{groups[other]!r}; security groups are region-scoped"
                )

        # Terms 2 and 3, polled together: an instance is only reachable once it is BOTH running and
        # holding a public IPv4, and those two converge separately.
        reachable = _poll_until(
            lambda e=e, region=region: sorted(
                i["InstanceId"] for i in _instances(e, Filters=tag_flt + [
                    {"Name": "instance-state-name", "Values": ["running"]},
                    {"Name": "instance.group-id", "Values": [groups[region]]}])
                if "PublicIpAddress" in i),
            lambda got, want=want: got == [want],
            timeout_s=300.0,
            description=f"{region} resolves SSH-reachability to exactly its own instance",
        )
        assert reachable == [want], (
            f"{region}: the derivation yielded {reachable!r}, expected [{want!r}]"
        )

        # The three regions are not sharing a store: this region sees its own three instances and
        # nobody else's.
        here = {i["InstanceId"] for i in _instances(e, Filters=tag_flt)}
        assert here == local, (
            f"{region}: the tag sweep returned {sorted(here)!r}, expected exactly this region's "
            f"{sorted(local)!r}"
        )
        foreign = here - local
        assert not foreign, (
            f"{region}: instances {sorted(foreign)!r} were launched in other regions but are visible "
            f"here"
        )

        # Each decoy is excluded for its OWN reason, asserted separately so that a single wrong
        # exclusion cannot be mistaken for the right one.
        d_group, d_nopub = decoys[region]
        in_open_group = {i["InstanceId"] for i in _instances(e, Filters=tag_flt + [
            {"Name": "instance.group-id", "Values": [groups[region]]}])}
        assert d_group not in in_open_group, (
            f"{region}: decoy {d_group!r} carries only the closed group but was selected by "
            f"instance.group-id={groups[region]!r}"
        )
        assert d_nopub in in_open_group, (
            f"{region}: decoy {d_nopub!r} carries the open group, so it must be selected by the group "
            f"term and excluded only by the public-IP term; it was not selected at all"
        )
        nopub = {i["InstanceId"]: i for i in _instances(e, InstanceIds=[d_nopub])}[d_nopub]
        assert "PublicIpAddress" not in nopub, (
            f"{region}: decoy {d_nopub!r} was launched with AssociatePublicIpAddress=False but reports "
            f"PublicIpAddress {nopub.get('PublicIpAddress')!r}"
        )

    # The union across the three regions is the flat answer the task reports, and it must be exactly
    # the three hits — the same total a merged store would produce, which is why the per-region
    # assertions above are the load-bearing ones and this is only the closing arithmetic.
    union: set[str] = set()
    for region in regions:
        e = ctx.client("ec2", region=region)
        union |= {i["InstanceId"] for i in _instances(e, Filters=tag_flt + [
            {"Name": "instance-state-name", "Values": ["running"]},
            {"Name": "instance.group-id", "Values": [groups[region]]}])
            if "PublicIpAddress" in i}
    assert union == all_expected, (
        f"the union across {list(regions)!r} is {sorted(union)!r}, expected {sorted(all_expected)!r}"
    )
    assert len(union) == len(regions), (
        f"one reachable instance per region is {len(regions)}; the derivation found {len(union)}"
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

    can_paginate is consulted first: some botocore versions have no DescribeInstances paginator.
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

def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI in this client's region.

    Derived, never hardcoded: an AMI id is region-scoped and rotates.
    """
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _own_net(ctx, region: str, want="t3.micro") -> dict:
    """A VPC and one subnet this check creates in `region`, in an AZ that actually OFFERS `want`.

    Offerings do not report zone state and zones do not report instance types, so both are read.
    The VPC has no internet gateway: a public IPv4 is still associated, but nothing is reachable.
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
    vpc = e.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: e.delete_vpc(VpcId=vpc)))
    subnet = e.create_subnet(VpcId=vpc, CidrBlock="10.74.1.0/24", AvailabilityZone=usable[0],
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

def _run(ctx, region: str, tag: str, *, count=1, groups=None, public=True) -> list[str]:
    """Launch `count` t3.micro instances in `region`, tagged at creation, and return their ids.

    Registers no teardown of its own: run() registers one terminate-everything net up front.
    """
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
    return [i["InstanceId"] for i in e.run_instances(**kw)["Instances"]]


def _terminate_all_net(ctx, launched: dict) -> None:
    """Issue every terminate, THEN wait for every instance to reach `terminated`. Raises on failure.

    Waiting matters: the security-group deletes pop next and fail on a still-attached ENI.
    """
    _leaks: list = []
    for region, ids in list(launched.items()):
        if not ids:
            continue
        try:
            ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidInstanceID.NotFound",):
                _leaks.append((f"could not terminate {ids!r} in {region}: {exc}", exc))
    for region, ids in list(launched.items()):
        if not ids:
            continue
        end = time.monotonic() + 300.0
        while True:
            try:
                states = [i["State"]["Name"] for i in _instances(
                    ctx.client("ec2", region=region), InstanceIds=ids)]
            except Exception as exc:  # noqa: BLE001
                teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
                if (
                    teardown_code not in ("InvalidInstanceID.NotFound",)
                    and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
                ):
                    _leaks.append((f"could not read {ids!r} in {region}: {exc}", exc))
                break
            if all(s == "terminated" for s in states):
                break
            if time.monotonic() >= end:
                _leaks.append(
                    (f"{region}: {ids!r} did not reach terminated (states {states!r})", None)
                )
                break
            time.sleep(8)
    if _leaks:
        raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
            (e for _, e in _leaks if e is not None), None
        )


def _sg(ctx, region: str, name: str, perms=()):
    """A security group in this check's own VPC in `region`, teardown registered before any ingress."""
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
    """Delete a security group, retrying while terminated instances' ENIs are still released."""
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
