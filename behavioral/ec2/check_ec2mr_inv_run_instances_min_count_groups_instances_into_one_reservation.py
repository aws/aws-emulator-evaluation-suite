"""ec2mr-inv-run-instances-min-count-groups-instances-into-one-reservation."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv-run-instances-min-count-groups-instances-into-one-reservation"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch launch produces ONE reservation holding every instance; separate launches do not merge.

    A caller that reads only `Reservations[0].Instances` silently loses instances once two launches
    are in play, so the reservation boundary itself is the claim.
    """
    tag = ctx.unique_name("sim2real-mrinv-resv-")
    region = ctx.region
    e = ctx.client("ec2", region=region)

    batch_resp, batch_ids = _launch(ctx, region, tag, count=3)
    batch_reservation = batch_resp["ReservationId"]
    assert len(batch_ids) == 3, f"MinCount=3 returned {len(batch_ids)} instances: {batch_ids!r}"
    assert batch_reservation, f"RunInstances returned no ReservationId: {batch_resp!r}"
    assert len({i["InstanceId"] for i in batch_resp["Instances"]}) == 3, (
        f"the batch launch returned duplicate instance ids: {batch_ids!r}"
    )

    single_resp, single_ids = _launch(ctx, region, tag)
    single_reservation = single_resp["ReservationId"]
    assert single_reservation != batch_reservation, (
        f"a second RunInstances call reused ReservationId {batch_reservation!r}; a reservation is one "
        f"launch request, so two calls must not share one"
    )

    want = set(batch_ids) | set(single_ids)
    flt = [{"Name": "tag:sim2real-probe", "Values": [tag]}]

    groups = _poll_until(
        lambda: _reservation_groups(e, flt),
        lambda g, n=len(want): sum(len(v) for v in g.values()) == n,
        timeout_s=120.0,
        description=f"all {len(want)} tagged instances are visible",
    )

    flat = {i for ids in groups.values() for i in ids}
    assert flat == want, (
        f"flattening Reservations[].Instances[] yielded {sorted(flat)!r}, expected {sorted(want)!r}"
    )
    assert len(groups) == 2, (
        f"two RunInstances calls must produce two reservations; DescribeInstances reports "
        f"{len(groups)}: {groups!r}"
    )
    assert sorted(groups[batch_reservation]) == sorted(batch_ids), (
        f"reservation {batch_reservation!r} should hold exactly the batch {sorted(batch_ids)!r}, it "
        f"holds {sorted(groups.get(batch_reservation, []))!r}"
    )
    assert groups[single_reservation] == single_ids, (
        f"reservation {single_reservation!r} should hold exactly {single_ids!r}, it holds "
        f"{groups.get(single_reservation)!r}"
    )
    assert sorted(len(v) for v in groups.values()) == [1, 3], (
        f"the reservation sizes must be 1 and 3, they are "
        f"{sorted(len(v) for v in groups.values())!r}"
    )

    # Reading only the first reservation must NOT be the whole answer — this is the assertion that
    # fails against an emulator which merges every instance into one reservation.
    first = sorted(groups.items())[0][1]
    assert set(first) != want, (
        f"the first reservation alone holds every tagged instance ({sorted(first)!r}); the two "
        f"launches have been merged into one reservation"
    )


def _reservation_groups(e, flt) -> dict:
    """ReservationId -> instance ids, paginated.

    The grouping is the subject, so this cannot reuse a flattening helper. can_paginate is consulted
    first because an older botocore has no DescribeInstances paginator and get_paginator would raise
    OperationNotPageableError, which reads as a fidelity failure.
    """
    out: dict[str, list[str]] = {}
    pages = (e.get_paginator("describe_instances").paginate(Filters=flt)
             if e.can_paginate("describe_instances")
             else _token_pages(e, flt))
    for page in pages:
        for res in page["Reservations"]:
            out.setdefault(res["ReservationId"], []).extend(
                i["InstanceId"] for i in res["Instances"])
    return out


def _token_pages(e, flt):
    """DescribeInstances pages by hand, for a botocore with no paginator for it."""
    token = None
    while True:
        kw = {"Filters": flt}
        if token:
            kw["NextToken"] = token
        resp = e.describe_instances(**kw)
        yield resp
        token = resp.get("NextToken")
        if not token:
            return

# ===== helpers =====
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

def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI in this client's region.

    Derived, never hardcoded: an AMI id is region-scoped and rotates, so a literal is both wrong in
    two of the three regions and stale within weeks.
    """
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _launch_subnet(ctx, region, e, want="t3.micro") -> str:
    """A shared-network subnet in an availability zone that actually OFFERS `want`.

    Both catalogues are load-bearing and neither alone is sufficient:
    describe_instance_type_offerings does not report zone STATE, and describe_availability_zones says
    nothing about instance types. Never hardcode a zone name — zone names are per-account aliases for
    different physical zones. Measured: an unqualified subnet landed in us-east-1e, which does not
    offer t3.micro, and the follow-up RunInstances failed Unsupported.

    The run's shared network is used deliberately: the VPC-per-region quota is unraised in the
    pool, and a carved check that creates its own VPC per region would consume it for no assertion.
    """
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = {z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered}
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    subnets = ctx.network(region).subnets
    subs = sorted(subnets[az] for az in usable if az in subnets)
    assert subs, (
        f"no shared-network subnet in an AZ offering {want!r}; usable AZs were {sorted(usable)!r}, "
        f"the network spans {sorted(subnets)!r}"
    )
    return subs[0]

def _launch(ctx, region, tag, *, count=1, groups=None, public=True):
    """Launch `count` t3.micro instances in `region`, tagged, with teardown registered immediately.

    Returns (run_instances response, instance ids). EC2 resources are tagged AT CREATION because an
    untagged leak bills and no tag-based cleanup can find it.
    """
    e = ctx.client("ec2", region=region)
    subnet = _launch_subnet(ctx, region, e)
    kw = {
        "ImageId": _ami(e),
        "InstanceType": "t3.micro",
        "MinCount": count,
        "MaxCount": count,
        "TagSpecifications": [{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real-probe", "Value": tag}, {"Key": "Name", "Value": tag}]}],
    }
    if public:
        kw["SubnetId"] = subnet
        if groups:
            kw["SecurityGroupIds"] = list(groups)
    else:
        # A shared-network subnet maps a public IP on launch, so suppressing it requires the
        # NetworkInterfaces form; SubnetId and SecurityGroupIds may not be repeated alongside it.
        nic = {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
        if groups:
            nic["Groups"] = list(groups)
        kw["NetworkInterfaces"] = [nic]
    resp = e.run_instances(**kw)
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_net(ctx, region, ids))
    return resp, ids

def _terminate_net(ctx, region: str, ids: list[str]) -> None:
    """The on_cleanup slot: terminate, letting a failed delete raise instead of swallowing it."""
    ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
