"""instance-credit-specifications-page-chain-lists-each-own-instance-once."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-credit-specifications-page-chain-lists-each-own-instance-once"
GROUP = "pagination"
SERVICES = ["ec2"]

_TYPE = "t4g.nano"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_PAGE = 5
_FLEET = _PAGE + 1


def _wait(read, what: str, ctx, cap_s: float = 300.0, floor_s: float = 30.0):
    """Poll ``read`` until it returns something truthy, inside the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, min(cap_s, (left - 30.0) if left is not None else cap_s))
    deadline = time.monotonic() + budget
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget:.0f}s waiting for {what}")
        time.sleep(2)


def _states(ec2, ids):
    """Each instance's state name; empty while a fresh launch is not yet readable."""
    found = {}
    try:
        for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids)):
            for res in page["Reservations"]:
                for inst in res["Instances"]:
                    found[inst["InstanceId"]] = inst["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return {}
    return found


def _terminate(ec2, ctx, ids):
    """Terminate the instances and wait until every one reads terminated."""
    ec2.terminate_instances(InstanceIds=list(ids))
    _wait(lambda: list(_states(ec2, ids).values()) == ["terminated"] * len(ids),
          "the instances to terminate", ctx)


def _delete_network(ec2, vpc_id, subnet_holder):
    """Delete the subnet and VPC only once nothing but terminated instances remain in them."""
    subnet_id = subnet_holder.get("id")
    if subnet_id:
        held = [
            (i["InstanceId"], i["State"]["Name"])
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
            for r in page["Reservations"] for i in r["Instances"]
            if i["State"]["Name"] != "terminated"
        ]
        if held:
            raise AssertionError(f"network kept in place: instances still in the subnet {held!r}")
        _gone(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    _gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")


def _gone(undo, not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


def _tagspec(kind: str, name: str):
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _walk(call, items: str, **request):
    """Every page of ``call`` at MaxResults=_PAGE, following NextToken until a page has none."""
    pages, token = [], None
    for _ in range(40):
        kwargs = dict(request, MaxResults=_PAGE)
        if token:
            kwargs["NextToken"] = token
        resp = call(**kwargs)
        pages.append((resp[items], resp.get("NextToken")))
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError("the NextToken chain did not end within 40 pages")


def _launch_fleet(ctx, ec2, name, cidr, **launch):
    """A VPC, one subnet in a zone offering _TYPE and _FLEET running instances in it."""
    ssm = ctx.client("ssm")
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"public AMI parameter resolved to {ami!r}"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock=f"{cidr}/24",
                            TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    holder: dict = {}
    ctx.on_cleanup(lambda v=vpc_id: _delete_network(ec2, v, holder))
    assert vpc_id.startswith("vpc-"), f"vpc id has shape {vpc_id[:4]!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"{cidr}/26", AvailabilityZone=zones[0],
                                  TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    holder["id"] = subnet_id
    assert subnet_id.startswith("subnet-"), f"subnet id has shape {subnet_id[:7]!r}"

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=_FLEET, MaxCount=_FLEET,
        SubnetId=subnet_id, ClientToken=str(uuid.uuid4()),
        TagSpecifications=_tagspec("instance", name) + _tagspec("volume", name), **launch,
    )["Instances"]
    own = sorted(i["InstanceId"] for i in launched)
    ctx.on_cleanup(lambda ids=tuple(own): _terminate(ec2, ctx, ids))
    assert len(own) == _FLEET and all(i.startswith("i-") for i in own), (
        f"expected {_FLEET} instance ids of shape i-..., got {len(own)}"
    )
    _wait(lambda: list(_states(ec2, own).values()) == ["running"] * _FLEET,
          "every launched instance to run", ctx)
    return own


def _assert_chain(pages, own, key):
    """Pages stay within MaxResults, the chain ends tokenless, and each own item lists once."""
    sizes = [len(items) for items, _ in pages]
    assert all(n <= _PAGE for n in sizes), f"page sizes {sizes!r} exceed MaxResults {_PAGE}"
    assert len(pages) >= 2 and pages[0][1], (
        f"{_FLEET} own items at MaxResults {_PAGE} need a second page; got {len(pages)} page(s)"
    )
    assert pages[-1][1] is None, "the last page still carried a NextToken"
    listed = [entry[key] for items, _ in pages for entry in items]
    repeats = sorted({i for i in listed if listed.count(i) > 1})
    assert not repeats, f"{len(repeats)} item(s) appeared on more than one page"
    missing = sorted(set(own) - set(listed))
    assert not missing, f"{len(missing)} of {len(own)} own items never appeared in the chain"
    return [entry for items, _ in pages for entry in items if entry[key] in own]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceCreditSpecifications without ids pages unlimited instances at MaxResults 5:
    no page overfills, the NextToken chain lists each of six own instances once, ending tokenless.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/Query-Requests.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceCreditSpecifications.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-icsp-")
    own = _launch_fleet(ctx, ec2, name, "10.61.0.0", CreditSpecification={"CpuCredits": "unlimited"})

    def chain():
        pages = _walk(ec2.describe_instance_credit_specifications, "InstanceCreditSpecifications")
        listed = {e["InstanceId"] for items, _ in pages for e in items}
        return pages if set(own) <= listed else None

    pages = _wait(chain, "every own instance to appear in the paged listing", ctx)
    mine = _assert_chain(pages, own, "InstanceId")
    modes = sorted({e["CpuCredits"] for e in mine})
    assert modes == ["unlimited"], f"launched with unlimited credits, the pages report {modes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
