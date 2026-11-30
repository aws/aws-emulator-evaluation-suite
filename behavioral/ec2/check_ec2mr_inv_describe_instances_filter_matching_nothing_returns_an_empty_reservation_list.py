"""ec2mr-inv-describe-instances-filter-matching-nothing-returns-an-empty-reservation-list."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-instances-filter-matching-nothing-returns-an-empty-reservation-list"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A filter matching nothing answers with an empty Reservations list, not an error and not a token.

    The same call shape returns the matching instance once one exists, and a second unmatched filter
    stays empty too — so "empty" is a property of the filter, not of a quiet account.
    """
    tag = ctx.unique_name("sim2real-mrinv-empty-")
    region = ctx.region
    e = ctx.client("ec2", region=region)

    # The absence assertion comes first, while nothing carries the tag.
    miss = [{"Name": "tag:sim2real-probe", "Values": [tag]}]
    empty = e.describe_instances(Filters=miss)
    assert "Reservations" in empty, (
        f"DescribeInstances omitted the Reservations key entirely for a filter matching nothing: "
        f"{empty!r}"
    )
    assert empty["Reservations"] == [], (
        f"a filter matching nothing must return an empty Reservations list, it returned "
        f"{empty['Reservations']!r}"
    )
    assert "NextToken" not in empty, (
        f"an empty answer carried NextToken {empty.get('NextToken')!r}; a caller following it loops "
        f"forever over nothing"
    )

    # Positive control: the same call shape, once something matches. Without it the assertion above is
    # satisfied by an emulator that returns empty for every filter.
    _, ids = _launch(ctx, region, tag)
    got = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _instances(e, Filters=miss)),
        lambda g: len(g) == 1,
        timeout_s=120.0, description="the tagged instance becomes describable",
    )
    assert got == ids, (
        f"the positive control failed: the same filter should now return {ids!r}, it returned {got!r}"
    )

    # And a DIFFERENT unmatched tag is still empty, so "empty" is a property of the filter rather than
    # of the account being quiet.
    other = e.describe_instances(
        Filters=[{"Name": "tag:sim2real-probe", "Values": [tag + "-nope"]}])
    assert other["Reservations"] == [], (
        f"a second unmatched filter returned {other['Reservations']!r} while {tag!r} matches one "
        f"instance; the tag filter is not being applied"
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

    `can_paginate` is consulted before `get_paginator` because an older botocore has no
    DescribeInstances paginator and raises OperationNotPageableError.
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
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
