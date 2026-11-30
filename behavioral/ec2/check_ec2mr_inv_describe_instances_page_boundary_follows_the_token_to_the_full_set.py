"""ec2mr-inv-describe-instances-page-boundary-follows-the-token-to-the-full-set."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-instances-page-boundary-follows-the-token-to-the-full-set"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A page boundary crossed by hand and by the paginator both reach the same complete set.

    Page one holds exactly MaxResults and a token, page two the rest and none, with no overlap.
    """
    tag = ctx.unique_name("sim2real-mrinv-page-")
    region = ctx.region
    e = ctx.client("ec2", region=region)
    # Six instances under a unique tag make the page boundary deterministic.
    page_size = 5
    total = 6

    _, ids = _launch(ctx, region, tag, count=total)
    assert len(ids) == total, f"expected {total} instances, RunInstances returned {ids!r}"

    flt = [{"Name": "tag:sim2real-probe", "Values": [tag]}]
    _poll_until(
        lambda: len(_instances(e, Filters=flt)),
        lambda n: n == total,
        timeout_s=180.0, description=f"all {total} tagged instances are describable",
    )

    first = e.describe_instances(Filters=flt, MaxResults=page_size)
    page1 = [i["InstanceId"] for r in first["Reservations"] for i in r["Instances"]]
    assert len(page1) == page_size, (
        f"MaxResults={page_size} over {total} instances must return exactly {page_size} on the first "
        f"page, it returned {len(page1)}: {page1!r}"
    )
    token = first.get("NextToken")
    assert token, (
        f"the first page returned {len(page1)} of {total} instances but carried no NextToken, so the "
        f"remaining {total - len(page1)} are unreachable"
    )

    second = e.describe_instances(Filters=flt, MaxResults=page_size, NextToken=token)
    page2 = [i["InstanceId"] for r in second["Reservations"] for i in r["Instances"]]
    assert len(page2) == total - page_size, (
        f"the second page should hold the remaining {total - page_size} instances, it holds "
        f"{len(page2)}: {page2!r}"
    )
    assert "NextToken" not in second, (
        f"the second page completes the set of {total} but still carries NextToken "
        f"{second.get('NextToken')!r}"
    )

    overlap = sorted(set(page1) & set(page2))
    assert not overlap, f"instances {overlap!r} appear on both pages"
    assert sorted(page1 + page2) == sorted(ids), (
        f"the two pages together hold {sorted(page1 + page2)!r}, expected {sorted(ids)!r}"
    )

    # The paginator is the variation: same asserted end state, a different route through the token.
    assert e.can_paginate("describe_instances") is True, (
        f"botocore reports can_paginate('describe_instances') = "
        f"{e.can_paginate('describe_instances')!r}, so the paginated route cannot be graded"
    )
    walked: list[str] = []
    pages = 0
    for page in e.get_paginator("describe_instances").paginate(
            Filters=flt, PaginationConfig={"PageSize": page_size}):
        pages += 1
        walked.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    assert sorted(walked) == sorted(ids), (
        f"the paginator walked {sorted(walked)!r}, expected {sorted(ids)!r}"
    )
    assert pages == 2, (
        f"a PageSize of {page_size} over {total} instances is two pages; the paginator yielded "
        f"{pages}"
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

def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI; AMI ids are region-scoped and rotate."""
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _own_subnet(ctx, e, tag, want="t3.micro") -> str:
    """A subnet in a VPC this check creates, in an available AZ that actually offers `want`.

    Offerings never report zone state and AZ listings say nothing about instance types.
    """
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    tags = [{"Key": "sim2real-probe", "Value": tag}, {"Key": "Name", "Value": tag}]
    vpc = e.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: e.delete_vpc(VpcId=vpc)))
    subnet = e.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=usable[0],
                             TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: e.delete_subnet(SubnetId=subnet)))
    return subnet


def _delete_retrying(call, *, budget_s: float = 420.0) -> None:
    """One teardown delete, retried while terminated instances' interfaces drain; raises otherwise."""
    from botocore.exceptions import ClientError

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
    subnet = _own_subnet(ctx, e, tag)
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
        # Suppressing a public IP explicitly requires the NetworkInterfaces form; SubnetId and
        # SecurityGroupIds may not be repeated alongside it.
        nic = {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
