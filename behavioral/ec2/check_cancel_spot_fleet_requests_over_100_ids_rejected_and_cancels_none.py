"""cancel-spot-fleet-requests-over-100-ids-rejected-and-cancels-none."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-spot-fleet-requests-over-100-ids-rejected-and-cancels-none"
GROUP = "spot-fleet"
SERVICES = ["ec2"]

_FLEET_ID = r"sfr-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(call):
    """Return (code, message) of the ClientError ``call`` raises; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fleet_role(ctx, iam, ec2_tag):
    """A role Spot Fleet assumes, with an inline policy for launching and tagging Spot capacity."""
    role_name = ctx.unique_name("sim2real-sfr-cap-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "spotfleet.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": ec2_tag}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", arn), (
        f"role ARN has an unexpected form: {arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeImages",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeInstanceStatus",
                    "ec2:RequestSpotInstances",
                    "ec2:RunInstances",
                    "ec2:TerminateInstances",
                    "ec2:CreateTags",
                ],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="spot-capacity", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="spot-capacity"),
            "NoSuchEntity",
        )
    )
    return arn


def _amazon_linux_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _request_fleet(ec2, config):
    """RequestSpotFleet, retrying while a role created moments ago is not yet assumable."""
    for attempt in range(8):
        try:
            return ec2.request_spot_fleet(SpotFleetRequestConfig=config)["SpotFleetRequestId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestConfig" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _fleet_state(ec2, fleet_id):
    rows = ec2.describe_spot_fleet_requests(SpotFleetRequestIds=[fleet_id])["SpotFleetRequestConfigs"]
    assert len(rows) == 1, f"expected one fleet for its id, got {len(rows)}"
    return rows[0]["SpotFleetRequestState"]


def _wait_state(ec2, fleet_id, want, *, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        state = _fleet_state(ec2, fleet_id)
        if state == want:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet did not reach {want!r} within {budget_s}s; last {state!r}")
        time.sleep(2)


def _cancel_and_settle(ec2, fleet_id, budget_s):
    """Cancel the fleet (terminating anything it holds) and wait until it is cancelled."""
    ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=[fleet_id], TerminateInstances=True)
    _wait_state(ec2, fleet_id, "cancelled", budget_s=budget_s)


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CancelSpotFleetRequests takes at most 100 IDs: 101 IDs naming a live fleet are refused and
    the fleet stays active, while 100 IDs cancel it and report each unknown ID unsuccessful.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CancelSpotFleetRequests.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-sfr-limit-")
    role_arn = _fleet_role(ctx, iam, label)
    config = {
        "IamFleetRole": role_arn,
        "AllocationStrategy": "lowestPrice",
        "TargetCapacity": 0,
        "Type": "maintain",
        "LaunchSpecifications": [{"ImageId": _amazon_linux_image(ec2), "InstanceType": "t3.micro"}],
        "TagSpecifications": [
            {"ResourceType": "spot-fleet-request", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    }
    fleet_id = _request_fleet(ec2, config)
    ctx.on_cleanup(lambda f=fleet_id: _cancel_and_settle(ec2, f, 600))
    assert re.fullmatch(_FLEET_ID, fleet_id), f"SpotFleetRequestId has an unexpected form: {fleet_id!r}"
    _wait_state(ec2, fleet_id, "active", budget_s=120)

    unknown = [f"sfr-{uuid.uuid5(uuid.NAMESPACE_URL, f'{label}/{i}')}" for i in range(100)]

    over = [fleet_id] + unknown
    assert len(over) == 101, f"built {len(over)} ids, expected 101"
    code, message = _refusal(
        lambda: ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=over, TerminateInstances=True)
    )
    assert (code, message) == (
        "InvalidParameterValue",
        "1 validation error detected: Value '[" + ", ".join(over) + "]' at 'spotFleetRequestId' "
        "failed to satisfy constraint: Member must have length less than or equal to 100",
    ), f"101 IDs answered code {code!r} and a message of {len(message or '')} characters"
    held = [_fleet_state(ec2, fleet_id) for _ in range(3)]
    assert held == ["active"] * 3, f"the refused request moved the fleet out of active: {held!r}"

    at_limit = [fleet_id] + unknown[:99]
    assert len(at_limit) == 100, f"built {len(at_limit)} ids, expected 100"
    resp = ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=at_limit, TerminateInstances=True)
    ok = resp["SuccessfulFleetRequests"]
    assert [r["SpotFleetRequestId"] for r in ok] == [fleet_id], (
        f"expected only the live fleet among successful cancellations, got {len(ok)} rows"
    )
    assert ok[0]["PreviousSpotFleetRequestState"] == "active", (
        f"previous state {ok[0]['PreviousSpotFleetRequestState']!r}, expected 'active'"
    )
    failed = resp["UnsuccessfulFleetRequests"]
    assert {r["SpotFleetRequestId"] for r in failed} == set(unknown[:99]), (
        f"unsuccessful rows name {len(failed)} ids; expected exactly the 99 unknown ones"
    )
    errors = {(r["Error"]["Code"], r["Error"]["Message"]) for r in failed}
    assert errors == {
        (
            "fleetRequestIdDoesNotExist",
            "Spot Fleet Request cancellation failed. Spot Fleet Request not found.",
        )
    }, f"unknown ids carried errors {errors!r}"

    _wait_state(ec2, fleet_id, "cancelled", budget_s=600)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
