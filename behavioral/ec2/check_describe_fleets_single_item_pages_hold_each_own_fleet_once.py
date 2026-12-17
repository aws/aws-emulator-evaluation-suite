"""describe-fleets-single-item-pages-hold-each-own-fleet-once."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-fleets-single-item-pages-hold-each-own-fleet-once"
GROUP = "pagination"
SERVICES = ["ec2"]

_FLEETS = 3


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_fleets(ec2, fleet_ids):
    """Delete the fleets in one call, raise on a refused entry, and wait until each reads deleted."""
    answer = ec2.delete_fleets(FleetIds=list(fleet_ids), TerminateInstances=True)
    refused = [
        e for e in answer.get("UnsuccessfulFleetDeletions", [])
        if e.get("Error", {}).get("Code") != "fleetIdDoesNotExist"
    ]
    if refused:
        raise AssertionError(f"DeleteFleets refused: {refused!r}")
    deadline = time.monotonic() + 120
    while True:
        live = [
            f["FleetId"] for f in ec2.describe_fleets(FleetIds=list(fleet_ids))["Fleets"]
            if not f["FleetState"].startswith("deleted")
        ]
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleets {live!r} still not deleted")
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _amazon_linux_image(ec2):
    """The newest available Amazon-owned Amazon Linux 2023 x86_64 image id."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeFleets at MaxResults=1, followed token by token, lists each of three new fleets on
    exactly one page, matching the unpaged answer for the same filter; ids with MaxResults are refused.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fleet-pages-")
    image = _amazon_linux_image(ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]+", template_id), f"LaunchTemplateId has the form {template_id[:3]!r}..."

    # Zero capacity and a validity window days ahead: the fleets launch nothing.
    opens = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(days=2)
    own = []
    for _ in range(_FLEETS):
        fleet_id = ec2.create_fleet(
            Type="maintain",
            ValidFrom=opens,
            LaunchTemplateConfigs=[
                {"LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "1"}}
            ],
            TargetCapacitySpecification={
                "TotalTargetCapacity": 0,
                "DefaultTargetCapacityType": "on-demand",
            },
            TagSpecifications=[{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": name}]}],
        )["FleetId"]
        ctx.on_cleanup(lambda fid=fleet_id: _remove_fleets(ec2, [fid]))
        assert re.fullmatch(r"fleet-[0-9a-f-]+", fleet_id), f"FleetId has the form {fleet_id[:6]!r}..."
        own.append(fleet_id)
    mine = set(own)
    assert len(mine) == _FLEETS, f"three creates returned ids {own!r}"

    # The run's tag scopes the walk to the fleets created here.
    flt = [
        {"Name": "tag:sim2real", "Values": [name]},
        {"Name": "type", "Values": ["maintain"]},
        {"Name": "fleet-state", "Values": ["submitted"]},
    ]
    deadline = time.monotonic() + 60
    while True:
        unpaged = [f["FleetId"] for f in ec2.describe_fleets(Filters=flt)["Fleets"] if f["FleetId"] in mine]
        if set(unpaged) == mine:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged filtered listing held {sorted(unpaged)!r} of {sorted(mine)!r}")
        time.sleep(2)

    seen = []
    page_sizes = []
    token = None
    left = ctx.time_left()
    walk_until = time.monotonic() + (90.0 if left is None else min(90.0, left / 2))
    while True:
        kwargs = {"Filters": flt, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_fleets(**kwargs)
        page_sizes.append(len(page["Fleets"]))
        seen.extend(f["FleetId"] for f in page["Fleets"] if f["FleetId"] in mine)
        token = page.get("NextToken")
        if not token:
            break
        if time.monotonic() > walk_until:
            raise AssertionError(f"still paging after {len(page_sizes)} one-item pages; sizes {page_sizes!r}")

    assert all(size <= 1 for size in page_sizes), f"a MaxResults=1 page was larger: {page_sizes!r}"
    assert len(seen) == len(set(seen)), f"an own fleet appeared on two pages: {seen!r}"
    assert sorted(seen) == sorted(unpaged), (
        f"the joined pages held own fleets {sorted(seen)!r}, the unpaged listing {sorted(unpaged)!r}"
    )

    code, message = _refusal(lambda: ec2.describe_fleets(FleetIds=own, MaxResults=1))
    assert (code, message) == (
        "InvalidParameterCombination",
        "Parameter: FleetId and Parameter: MaxResults can not be specified together.",
    ), f"FleetIds with MaxResults was answered {(code, message)!r}"
    by_id = {f["FleetId"] for f in ec2.describe_fleets(FleetIds=own)["Fleets"]}
    assert by_id == mine, f"the same ids without MaxResults listed {sorted(by_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
