"""fleet-excess-capacity-policy-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fleet-excess-capacity-policy-outside-enum-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_UNLISTED_POLICY = "terminate-all"
_ABSENT_TEMPLATE = "lt-0000000000000000a"
_POLICY_REFUSAL = (
    "InvalidParameter",
    "The provided ExcessCapacityTerminationPolicy is not valid",
)
_TEMPLATE_REFUSAL = (
    "InvalidFleetConfig",
    "Following LaunchTemplateSpecifications are either malformed or does not exist: "
    f"[LaunchTemplateId: {_ABSENT_TEMPLATE}, Version: $Latest].",
)
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_fleet(ec2, fleet_id: str):
    """Delete a fleet that should never have been created, terminating whatever it launched."""

    def undo() -> None:
        out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
        failed = out.get("UnsuccessfulFleetDeletions") or []
        if failed:
            raise AssertionError(f"DeleteFleets did not delete {fleet_id}: {failed!r}")

    return undo


def _refusal(ctx, ec2, request: dict) -> tuple:
    """(code, message) CreateFleet answers; an accepted request is deleted and fails the check."""
    try:
        made = ec2.create_fleet(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    if made.get("FleetId"):
        ctx.on_cleanup(_drop_fleet(ec2, made["FleetId"]))
    raise AssertionError(f"CreateFleet should have been refused, but it answered {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses an excess capacity termination policy outside termination and
    no-termination as InvalidParameter before it looks up the launch template; an allowed
    policy reaches that lookup, a dry run answers before the policy is checked, and no fleet exists.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-fleetpol-")
    owned = [{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": label}]}]

    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template),
        "InvalidLaunchTemplateId.NotFound",
    ))

    def request(policy: str, template_id: str, **extra) -> dict:
        return {
            "Type": "maintain",
            "ExcessCapacityTerminationPolicy": policy,
            "LaunchTemplateConfigs": [{"LaunchTemplateSpecification": {
                "LaunchTemplateId": template_id, "Version": "$Latest"}}],
            "TargetCapacitySpecification": {
                "TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
            "TagSpecifications": owned,
            **extra,
        }

    unlisted = _refusal(ctx, ec2, request(_UNLISTED_POLICY, _ABSENT_TEMPLATE))
    assert unlisted == _POLICY_REFUSAL, (
        f"an unlisted policy beside a missing template: expected {_POLICY_REFUSAL!r}, "
        f"got {unlisted!r}"
    )

    # Legal neighbour: only the policy changes, so the refusal moves to the template lookup.
    allowed = _refusal(ctx, ec2, request("termination", _ABSENT_TEMPLATE))
    assert allowed == _TEMPLATE_REFUSAL, (
        f"an allowed policy beside a missing template: expected {_TEMPLATE_REFUSAL!r}, "
        f"got {allowed!r}"
    )

    dry = _refusal(ctx, ec2, request(_UNLISTED_POLICY, template, DryRun=True))
    assert dry == _DRY_RUN, (
        f"a dry run with an unlisted policy on an existing template: expected {_DRY_RUN!r}, "
        f"got {dry!r}"
    )

    mine = [
        fleet["FleetId"]
        for page in ec2.get_paginator("describe_fleets").paginate()
        for fleet in page["Fleets"]
        if {"Key": "sim2real", "Value": label} in fleet.get("Tags", [])
    ]
    assert mine == [], (
        f"no fleet should carry this run's tag after three refused requests; "
        f"DescribeFleets lists {len(mine)} such fleet(s)"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
