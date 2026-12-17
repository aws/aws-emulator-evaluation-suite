"""describe-instance-status-with-ids-and-max-results-together-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instance-status-with-ids-and-max-results-together-rejected"
GROUP = "instance-status"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _refusal(call):
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rows(ec2, instance_id):
    """Status rows for the instance, all states included; None while the id is not yet visible."""
    try:
        return ec2.describe_instance_status(
            InstanceIds=[instance_id], IncludeAllInstances=True
        )["InstanceStatuses"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _until_rows(ec2, instance_id, done, what, budget_s=600):
    deadline = time.monotonic() + budget_s
    while True:
        rows = _rows(ec2, instance_id)
        if rows is not None and done(rows):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {rows!r}")
        time.sleep(2)


def _terminate(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_rows(ec2, instance_id, lambda r: [x["InstanceState"]["Name"] for x in r] == ["terminated"],
                "instance terminated")


def _shaped(value, pattern, what):
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} {value!r} is not {pattern}"
    return value


def _paged_ids(ec2, page_size, max_pages=200):
    """Instance ids across every DescribeInstanceStatus page of page_size, following NextToken."""
    ids, token = [], None
    for _ in range(max_pages):
        kwargs = {"MaxResults": page_size, "IncludeAllInstances": True}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_instance_status(**kwargs)
        rows = page["InstanceStatuses"]
        assert len(rows) <= page_size, f"MaxResults {page_size} returned a page of {len(rows)} rows"
        ids.extend(r["InstanceId"] for r in rows)
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"DescribeInstanceStatus still returned a NextToken after {max_pages} pages")


def _amazon_linux_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image is owned by amazon in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2, instance_type):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type!r}"
    return zones[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceStatus refuses InstanceIds and MaxResults in one request; the same ids alone
    return the instance's row, and MaxResults alone is accepted, with pages of at most that many
    rows that, followed to the end, list the instance exactly once.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-statpage-")

    def tagged(*kinds):
        return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": label},
                                             {"Key": "Name", "Value": label}]} for k in kinds]

    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc VpcId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.1.0/24", AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=tagged("subnet"),
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "CreateSubnet SubnetId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=_amazon_linux_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, TagSpecifications=tagged("instance", "volume"),
    )["Instances"][0]["InstanceId"]
    _shaped(instance_id, r"i-[0-9a-f]{8,17}", "RunInstances InstanceId")
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))

    rows = _until_rows(ec2, instance_id, lambda r: len(r) == 1, "a status row for the new instance")
    assert rows[0]["InstanceId"] == instance_id, "the status row names another instance"

    refused = _refusal(lambda: ec2.describe_instance_status(
        InstanceIds=[instance_id], MaxResults=5, IncludeAllInstances=True))
    expected = ("InvalidParameterCombination",
                "The parameter instanceIdsSet cannot be used with the parameter maxResults")
    assert refused == expected, f"InstanceIds with MaxResults answered {refused!r}, expected {expected!r}"

    listed = _paged_ids(ec2, 5)
    assert listed.count(instance_id) == 1, (
        f"MaxResults 5 pages, followed to the end, list the instance {listed.count(instance_id)} times"
    )

    again = _rows(ec2, instance_id)
    assert again is not None and [r["InstanceId"] for r in again] == [instance_id], (
        f"after the refused request the ids alone returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
