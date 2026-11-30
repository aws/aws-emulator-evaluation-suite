"""ec2mr-inv-describe-instances-rejects-an-instance-id-from-another-region."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-instances-rejects-an-instance-id-from-another-region"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance id looked up through the wrong region's client is REFUSED, not answered.

    The identical id succeeds through its owning region's endpoint and is rejected through
    another's, and neither an id filter nor a tag filter leaks it there silently either.
    """
    tag = ctx.unique_name("sim2real-mrinv-xregion-")
    # region-pinned: the task's own Region owns the resource, and us-west-2 is the scenario Region
    # the lookup is sent to.
    home = "us-east-1"
    away = "us-west-2"

    _, ids = _launch(ctx, home, tag)
    iid = ids[0]
    e_home = ctx.client("ec2", region=home)
    e_away = ctx.client("ec2", region=away)

    # Positive control FIRST, in the owning region, so the rejection below cannot be a bad id.
    owned = _poll_until(
        lambda: [i["InstanceId"] for i in _settling(e_home, InstanceIds=[iid])],
        lambda got: got == [iid],
        timeout_s=120.0, description=f"{iid} is describable in {home}",
    )
    assert owned == [iid], f"positive control in {home} returned {owned!r}, expected [{iid!r}]"

    # Break exactly one thing: the region the client points at.
    code, message = _error(lambda: e_away.describe_instances(InstanceIds=[iid]))
    assert code == "InvalidInstanceID.NotFound", (
        f"looking {iid!r} (an instance in {home}) up through a {away} client raised {code!r}, "
        f"expected InvalidInstanceID.NotFound"
    )
    assert message == f"The instance ID '{iid}' does not exist", (
        f"unexpected InvalidInstanceID.NotFound message: {message!r}"
    )

    # Effect absent: the id does not reach the away region by the filter route either. This form is
    # separate because a filter does not validate ids, so it answers with an empty list rather than an
    # error — and an emulator that leaks the instance leaks it HERE, silently.
    stray = [i["InstanceId"] for i in _instances(
        e_away, Filters=[{"Name": "instance-id", "Values": [iid]}])]
    assert stray == [], (
        f"a {away} client returned {stray!r} for an instance-id filter naming {iid!r}, which lives in "
        f"{home}; the two regions share one instance store"
    )
    tagged_away = [i["InstanceId"] for i in _instances(
        e_away, Filters=[{"Name": "tag:sim2real-probe", "Values": [tag]}])]
    assert tagged_away == [], (
        f"a {away} client returned {tagged_away!r} for tag {tag!r}, which was applied only in {home}"
    )

    # Positive control AFTER the rejection: the refused call left the owning region's answer unchanged.
    still = [i["InstanceId"] for i in _instances(e_home, InstanceIds=[iid])]
    assert still == [iid], (
        f"{iid!r} is no longer describable in {home} after the {away} rejection: {still!r}"
    )

# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and returning "" would turn it into
    something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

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
    """Every instance matching kw, flattened out of Reservations, paginated to the full set.

    `can_paginate` is consulted before `get_paginator` because an older botocore has no
    DescribeInstances paginator and raises OperationNotPageableError, which would read as a
    fidelity failure rather than a plumbing gap.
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
    """``_instances`` while a JUST-LAUNCHED id may not have propagated yet.

    MEASURED: DescribeInstances by InstanceIds raises InvalidInstanceID.NotFound for seconds after
    RunInstances returned the id, so a visibility poll whose probe calls _instances directly dies on
    the propagation window instead of waiting it out. Only the propagation code is absorbed, only
    while polling for the instance to APPEAR, and the caller's predicate still has to be met before
    the deadline — so a target that never shows the instance still fails.
    """
    try:
        return _instances(e, **kw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise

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
    """The on_cleanup slot: terminate, raising on anything but the ids already being gone."""
    try:
        ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
