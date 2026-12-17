"""cancel-spot-fleet-requests-past-100-ids-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-spot-fleet-requests-past-100-ids-rejected"
GROUP = "spot-fleet"
SERVICES = ["ec2"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "spotfleet.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_FLEET_PERMISSIONS = {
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
        },
        {
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": "*",
            "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}},
        },
    ],
}


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _fleet_state(ec2, fleet_id):
    configs = ec2.describe_spot_fleet_requests(SpotFleetRequestIds=[fleet_id])["SpotFleetRequestConfigs"]
    assert [c["SpotFleetRequestId"] for c in configs] == [fleet_id], (
        f"DescribeSpotFleetRequests for one id returned {len(configs)} configs"
    )
    return configs[0]["SpotFleetRequestState"]


def _await_state(ec2, fleet_id, accept, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        state = _fleet_state(ec2, fleet_id)
        if state in accept:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet still {state!r} after {budget_s:.0f}s waiting for {sorted(accept)}")
        time.sleep(2)


def _make_role(ctx, iam):
    name = ctx.unique_name("sim2real-sfrole-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]

    def _drop():
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="fleet")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    iam.put_role_policy(RoleName=name, PolicyName="fleet", PolicyDocument=json.dumps(_FLEET_PERMISSIONS))
    return role["Arn"]


def _request_fleet(ec2, config):
    """RequestSpotFleet, retried while the new role has not yet propagated to EC2."""
    for attempt in range(8):
        try:
            return ec2.request_spot_fleet(SpotFleetRequestConfig=config)["SpotFleetRequestId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestConfig" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _cancel_and_settle(ctx, ec2, fleet_id):
    """Cancel the fleet and wait until it is cancelled, so its role outlives it."""
    try:
        ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=[fleet_id], TerminateInstances=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestId.NotFound":
            raise
        return
    _await_state(ec2, fleet_id, {"cancelled"}, _cap(ctx, 600.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelSpotFleetRequests with 101 ids is refused and cancels nothing, the fleet among them stays
    active; with 100 ids it cancels that fleet and lists each unknown id under UnsuccessfulFleetRequests.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    role_arn = _make_role(ctx, iam)
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"public AMI parameter holds {image_id!r}"

    config = {
        "IamFleetRole": role_arn,
        "AllocationStrategy": "lowestPrice",
        "TargetCapacity": 0,
        "Type": "maintain",
        "LaunchSpecifications": [{"ImageId": image_id, "InstanceType": "t3.micro"}],
        "TagSpecifications": [
            {"ResourceType": "spot-fleet-request", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    }
    fleet_id = _request_fleet(ec2, config)
    ctx.on_cleanup(lambda f=fleet_id: _cancel_and_settle(ctx, ec2, f))
    assert re.fullmatch(r"sfr-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fleet_id), (
        f"SpotFleetRequestId {fleet_id!r} is not of the form sfr-<uuid>"
    )
    state = _await_state(ec2, fleet_id, {"active"}, _cap(ctx, 120.0))
    assert state == "active", f"the zero-capacity fleet settled in {state!r}"

    unknown = [f"sfr-00000000-0000-4000-8000-{n:012x}" for n in range(1, 101)]

    too_many = [fleet_id, *unknown]
    code, message = _refusal(
        lambda: ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=too_many, TerminateInstances=True)
    )
    expected = (
        f"1 validation error detected: Value '[{', '.join(too_many)}]' at 'spotFleetRequestId' "
        "failed to satisfy constraint: Member must have length less than or equal to 100"
    )
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"cancelling 101 ids answered code {code!r} and a message of {len(message or '')} chars "
        f"ending {(message or '')[-90:]!r}"
    )
    state = _fleet_state(ec2, fleet_id)
    assert state == "active", f"the refused 101-id cancellation moved the fleet to {state!r}"

    answer = ec2.cancel_spot_fleet_requests(
        SpotFleetRequestIds=[fleet_id, *unknown[:99]], TerminateInstances=True
    )
    done = answer["SuccessfulFleetRequests"]
    assert [(d["SpotFleetRequestId"], d["PreviousSpotFleetRequestState"], d["CurrentSpotFleetRequestState"])
            for d in done] == [(fleet_id, "active", "cancelled_terminating")], (
        f"SuccessfulFleetRequests was {done!r}"
    )
    missed = answer["UnsuccessfulFleetRequests"]
    assert sorted(m["SpotFleetRequestId"] for m in missed) == sorted(unknown[:99]), (
        f"UnsuccessfulFleetRequests named {len(missed)} ids, expected the 99 unknown ones"
    )
    errors = {(m["Error"]["Code"], m["Error"]["Message"]) for m in missed}
    assert errors == {
        ("fleetRequestIdDoesNotExist", "Spot Fleet Request cancellation failed. Spot Fleet Request not found.")
    }, f"the unknown ids carried errors {errors!r}"

    state = _await_state(ec2, fleet_id, {"cancelled"}, _cap(ctx, 600.0))
    assert state == "cancelled", f"the cancelled fleet settled in {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
