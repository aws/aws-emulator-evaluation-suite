"""instant-fleet-unknown-override-instance-type-rejected-per-override."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instant-fleet-unknown-override-instance-type-rejected-per-override"
GROUP = "error-semantics"
SERVICES = ["ec2"]

# A public parameter every account can resolve; the template names no instance type of its own.
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_UNKNOWN_TYPE = "t3.gigantic"
_KNOWN_TYPE = "t3.micro"
_LT_ID = re.compile(r"^lt-[0-9a-f]{17}$")
_FLEET_ID = re.compile(r"^fleet-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fleet(ec2, fleet_id: str) -> dict:
    fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    assert len(fleets) == 1, f"DescribeFleets for one id returned {len(fleets)} fleets: {fleets!r}"
    return fleets[0]


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete the fleet unless it is already deleted; a refused deletion raises."""
    if _fleet(ec2, fleet_id)["FleetState"].startswith("deleted"):
        return
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    failed = out.get("UnsuccessfulFleetDeletions", [])
    if failed:
        raise AssertionError(f"DeleteFleets refused fleet deletion: {failed!r}")


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _poll(probe, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last value {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An instant fleet whose only override names a nonexistent instance type launches nothing and
    reports InvalidParameterValue for that override, while DryRun does not check the type at all."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-flit-")

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _IMAGE},
        TagSpecifications=_tag_spec("launch-template", name),
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert _LT_ID.match(lt_id), f"LaunchTemplateId has an unexpected form: {lt_id!r}"

    def fleet_request(instance_type: str) -> dict:
        return {
            "Type": "instant",
            "LaunchTemplateConfigs": [{
                "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id, "Version": "$Latest"},
                "Overrides": [{"InstanceType": instance_type}],
            }],
            "TargetCapacitySpecification": {"TotalTargetCapacity": 1,
                                            "DefaultTargetCapacityType": "on-demand"},
            "TagSpecifications": _tag_spec("fleet", name),
        }

    # Positive control: the same wiring with a real instance type is a well-formed fleet request.
    control = _error(lambda: ec2.create_fleet(DryRun=True, **fleet_request(_KNOWN_TYPE)))
    assert control == _DRY_RUN, (
        f"DryRun with {_KNOWN_TYPE} answered {control!r}, expected {_DRY_RUN!r}"
    )

    request = fleet_request(_UNKNOWN_TYPE)
    dry = _error(lambda: ec2.create_fleet(DryRun=True, **request))
    assert dry == _DRY_RUN, f"DryRun of the fleet request answered {dry!r}, expected {_DRY_RUN!r}"

    out = ec2.create_fleet(**request)
    fleet_id = out.get("FleetId")
    assert fleet_id, f"the instant fleet request returned no FleetId: {out!r}"
    ctx.on_cleanup(lambda fid=fleet_id: _delete_fleet(ec2, fid))
    assert _FLEET_ID.match(fleet_id), f"FleetId has an unexpected form: {fleet_id!r}"

    launched = [i for group in out.get("Instances", []) for i in group.get("InstanceIds", [])]
    assert launched == [], f"an override with an unknown instance type launched {launched!r}"
    errors = out.get("Errors", [])
    assert errors, f"the fleet reported no error for the unknown instance type: {out!r}"
    expected_message = f"Invalid value '{_UNKNOWN_TYPE}' for InstanceType."
    for err in errors:
        assert err.get("ErrorCode") == "InvalidParameterValue", f"unexpected error code: {err!r}"
        assert err.get("ErrorMessage") == expected_message, f"unexpected error message: {err!r}"
        spec = err["LaunchTemplateAndOverrides"]
        assert spec["LaunchTemplateSpecification"]["LaunchTemplateId"] == lt_id, (
            f"the error names another launch template: {spec!r}"
        )
        assert spec["Overrides"].get("InstanceType") == _UNKNOWN_TYPE, (
            f"the error names another override: {spec!r}"
        )

    record = _fleet(ec2, fleet_id)
    assert record["Type"] == "instant", f"the fleet record has type {record['Type']!r}"

    _delete_fleet(ec2, fleet_id)
    state = _poll(lambda: _fleet(ec2, fleet_id)["FleetState"], lambda s: s == "deleted",
                  budget_s=120.0, what="fleet state deleted")
    assert state == "deleted", f"the fleet ended in state {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
