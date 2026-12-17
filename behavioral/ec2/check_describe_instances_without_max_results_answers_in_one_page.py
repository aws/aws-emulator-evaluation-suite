"""describe-instances-without-max-results-answers-in-one-page."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-without-max-results-answers-in-one-page"
GROUP = "pagination"
SERVICES = ["ec2"]

_TYPE = "t3.nano"
# One more reservation than the smallest page MaxResults allows, so a paged read must split.
_SMALLEST_PAGE = 5
_RESERVATIONS = _SMALLEST_PAGE + 1
_CIDR = "10.74.0.0/16"
_SUBNET = "10.74.2.0/24"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what: str, budget_s: float):
    """Re-read every 2 s until ``ok(value)``; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _marked(kind: str, mark: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": mark}]}]


def _ids(answer: dict) -> list[str]:
    return [i["InstanceId"] for r in answer["Reservations"] for i in r["Instances"]]


def _all_gone(ec2, ids: list[str], budget_s: float) -> None:
    """Terminate every instance in one request, then wait for all of them at once."""
    ec2.terminate_instances(InstanceIds=ids)

    def states():
        res = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        return {i["InstanceId"]: i["State"]["Name"] for r in res for i in r["Instances"]}

    _until(states, lambda s: len(s) == len(ids) and set(s.values()) == {"terminated"},
           "every instance terminated", budget_s)


def _image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no available AL2023 minimal x86_64 image published by Amazon in this Region"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DescribeInstances request without MaxResults returns every match in one response with no
    NextToken, while the same filter at the smallest page size splits it across a token.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    budget_s = max(60.0, min(360.0, left / 4))
    mark = ctx.unique_name("sim2real-dipage-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_marked("vpc", mark))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=zones[0],
        TagSpecifications=_marked("subnet", mark),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    image_id = _image(ec2)
    launched: list[str] = []
    # One net for the whole set: a single terminate and one wait, registered before any launch.
    ctx.on_cleanup(lambda: _all_gone(ec2, list(launched), budget_s) if launched else None)
    for _ in range(_RESERVATIONS):
        new_id = ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
            TagSpecifications=_marked("instance", mark) + _marked("volume", mark),
        )["Instances"][0]["InstanceId"]
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", new_id), f"instance id {new_id!r} is not i- shaped"
        launched.append(new_id)
    want = set(launched)
    assert len(want) == _RESERVATIONS, f"{_RESERVATIONS} launches returned {len(want)} distinct ids"

    mine = [{"Name": "tag:sim2real", "Values": [mark]}]
    whole = _until(lambda: ec2.describe_instances(Filters=mine),
                   lambda a: set(_ids(a)) == want, f"all {_RESERVATIONS} instances listed", budget_s)
    assert "NextToken" not in whole, (
        f"a request without MaxResults returned a NextToken beside {len(_ids(whole))} instances"
    )
    assert len(whole["Reservations"]) == _RESERVATIONS, (
        f"one unpaginated response held {len(whole['Reservations'])} reservations, expected {_RESERVATIONS}"
    )

    paged: list[str] = []
    tokens = 0
    request = {"Filters": mine, "MaxResults": _SMALLEST_PAGE}
    for _ in range(_RESERVATIONS + 2):
        page = ec2.describe_instances(**request)
        assert len(page["Reservations"]) <= _SMALLEST_PAGE, (
            f"a MaxResults={_SMALLEST_PAGE} page held {len(page['Reservations'])} reservations"
        )
        paged.extend(_ids(page))
        token = page.get("NextToken")
        if not token:
            break
        tokens += 1
        request = {**request, "NextToken": token}
    else:
        raise AssertionError(f"the paged read was still returning tokens after {_RESERVATIONS + 2} pages")
    assert tokens >= 1, (
        f"{_RESERVATIONS} reservations at MaxResults={_SMALLEST_PAGE} came back without any NextToken"
    )
    assert sorted(paged) == sorted(want), (
        f"the paged read returned {len(paged)} ids ({len(set(paged) & want)} of ours), "
        f"expected exactly the {_RESERVATIONS} launched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
