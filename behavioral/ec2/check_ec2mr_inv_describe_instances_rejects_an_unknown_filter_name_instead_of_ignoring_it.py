"""ec2mr-inv-describe-instances-rejects-an-unknown-filter-name-instead-of-ignoring-it."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-instances-rejects-an-unknown-filter-name-instead-of-ignoring-it"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A misspelt filter name is REFUSED, not silently dropped to widen the query.

    `instance-state` versus `instance-state-name` is the pair a caller confuses; dropping the
    unrecognised filter would return every instance, terminated ones included, as a match.
    """
    tag = ctx.unique_name("sim2real-mrinv-filtname-")
    region = ctx.region
    e = ctx.client("ec2", region=region)

    _, ids = _launch(ctx, region, tag)
    iid = ids[0]
    good = [{"Name": "tag:sim2real-probe", "Values": [tag]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]}]

    # Positive control FIRST: the correctly spelt filter finds the instance.
    found = _poll_until(
        lambda: [i["InstanceId"] for i in _instances(e, Filters=good)],
        lambda got: got == [iid],
        timeout_s=120.0, description=f"{iid} matches the correctly spelt filter",
    )
    assert found == [iid], f"positive control returned {found!r}, expected [{iid!r}]"

    # Break exactly one thing: the filter NAME. 'instance-state' is not a DescribeInstances filter;
    # 'instance-state-name' is.
    got = _error_code(lambda: e.describe_instances(Filters=[
        {"Name": "tag:sim2real-probe", "Values": [tag]},
        {"Name": "instance-state", "Values": ["running"]}]))
    assert got == ("InvalidParameterValue", "The filter 'instance-state' is invalid"), (
        f"DescribeInstances with the unknown filter name 'instance-state' returned {got!r}, expected "
        f"('InvalidParameterValue', \"The filter 'instance-state' is invalid\"). An emulator that "
        f"returns a list here has dropped the filter and widened the answer"
    )

    # A second unknown name, so the rejection is about recognition rather than about that one string.
    got2 = _error_code(lambda: e.describe_instances(
        Filters=[{"Name": "instance-status", "Values": ["ok"]}]))
    assert got2 == ("InvalidParameterValue", "The filter 'instance-status' is invalid"), (
        f"DescribeInstances with the unknown filter name 'instance-status' returned {got2!r}, expected "
        f"('InvalidParameterValue', \"The filter 'instance-status' is invalid\")"
    )

    # Effect absent: the refused calls returned no data, so nothing could have been read from them.
    # Positive control again, unchanged.
    after = [i["InstanceId"] for i in _instances(e, Filters=good)]
    assert after == [iid], (
        f"the correctly spelt filter returned {after!r} after the two rejections, expected [{iid!r}]"
    )

    # And the correctly spelt filter is a real narrowing: a state it does not match returns nothing.
    narrowed = [i["InstanceId"] for i in _instances(e, Filters=[
        {"Name": "tag:sim2real-probe", "Values": [tag]},
        {"Name": "instance-state-name", "Values": ["terminated"]}])]
    assert narrowed == [], (
        f"filtering the live instance {iid!r} to instance-state-name=terminated returned "
        f"{narrowed!r}; the recognised filter is not being applied either"
    )

# ===== helpers =====
def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and a sentinel would turn it into
    something that reads like a naming difference.
    """
    from botocore.exceptions import ClientError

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
    """The on_cleanup slot: terminate the instances this check created.

    Not-found means they are already gone (a prior teardown or a run the check itself drove to
    terminal); any other failure raises so a leak is never silently recorded as clean.
    """
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
