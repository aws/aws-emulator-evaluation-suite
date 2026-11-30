"""ec2mr-inv-describe-instances-state-filter-excludes-a-terminated-instance."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-instances-state-filter-excludes-a-terminated-instance"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A four-state live filter drops a terminated instance at the same moment an unfiltered,
    tag-scoped sweep still returns it as terminated: EC2 keeps a terminated instance describable
    for a while, so the filter must discriminate rather than the instance merely vanishing.
    """
    tag = ctx.unique_name("sim2real-mrinv-state-")
    region = ctx.region
    e = ctx.client("ec2", region=region)

    _, ids = _launch(ctx, region, tag, count=2)
    assert len(ids) == 2, f"expected two instances, RunInstances returned {ids!r}"
    doomed, survivor = ids

    tag_flt = [{"Name": "tag:sim2real-probe", "Values": [tag]}]
    live_flt = tag_flt + [{"Name": "instance-state-name",
                           "Values": ["pending", "running", "stopping", "stopped"]}]

    # Both are in the live set before the transition, so the exclusion below is a change and not a
    # pre-existing condition.
    before = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _instances(e, Filters=live_flt)),
        lambda got: len(got) == 2,
        timeout_s=120.0, description="both instances are in the live-state set",
    )
    assert before == sorted(ids), (
        f"the live-state filter should see both {sorted(ids)!r} before the terminate, it saw "
        f"{before!r}"
    )

    e.terminate_instances(InstanceIds=[doomed])
    _poll_until(
        lambda: _instances(e, InstanceIds=[doomed])[0]["State"]["Name"],
        lambda s: s == "terminated",
        timeout_s=300.0, interval_s=5.0,
        description=f"{doomed} reaches terminated",
    )

    # Effect: the terminated instance is gone from the filtered answer...
    live = sorted(i["InstanceId"] for i in _instances(e, Filters=live_flt))
    assert live == [survivor], (
        f"the live-state filter should now return only {survivor!r}, it returned {live!r}; "
        f"{doomed!r} is terminated and the filter names four non-terminal states"
    )

    # ...and STILL PRESENT unfiltered, with the terminal state. This is the differential barrier: it
    # separates "the filter works" from "the instance disappeared", which the first assertion alone
    # cannot do.
    every = {i["InstanceId"]: i["State"]["Name"] for i in _instances(e, Filters=tag_flt)}
    assert set(every) == set(ids), (
        f"the unfiltered tag sweep should still return both {sorted(ids)!r}, it returned "
        f"{sorted(every)!r} — a terminated instance stays describable, so its absence here means it "
        f"was forgotten rather than filtered"
    )
    assert every[doomed] == "terminated", (
        f"{doomed!r} reads as {every[doomed]!r} in the unfiltered sweep, expected 'terminated'"
    )
    assert every[survivor] in ("pending", "running"), (
        f"{survivor!r} reads as {every[survivor]!r}; it was never asked to stop"
    )

    # The state filter is a filter, not a no-op: asking for the terminal state alone returns exactly
    # the one instance that reached it.
    only_terminal = sorted(i["InstanceId"] for i in _instances(
        e, Filters=tag_flt + [{"Name": "instance-state-name", "Values": ["terminated"]}]))
    assert only_terminal == [doomed], (
        f"filtering to instance-state-name=terminated should return only {doomed!r}, it returned "
        f"{only_terminal!r}"
    )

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

def _instances(e, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated.

    The account is shared, so page one is not the answer; `can_paginate` is consulted before
    `get_paginator` because an older botocore has no DescribeInstances paginator and raises
    OperationNotPageableError, which would read as a fidelity failure.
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
    """The on_cleanup slot: terminate, returning only on the instances' own not-found code."""
    try:
        ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
