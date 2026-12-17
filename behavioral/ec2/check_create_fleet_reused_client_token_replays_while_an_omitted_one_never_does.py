"""create-fleet-reused-client-token-replays-while-an-omitted-one-never-does."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from botocore.handlers import generate_idempotent_uuid

from behavioral_harness import tags

CHECK = "create-fleet-reused-client-token-replays-while-an-omitted-one-never-does"
GROUP = "idempotency"
SERVICES = ["ec2"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FLEET_ID = r"fleet-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern: str, what: str) -> None:
    """Raise unless ``value`` matches the documented id ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has an unexpected form: {value!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete one fleet unless a read already shows it deleted; any per-fleet failure raises."""
    found = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    if found and found[0]["FleetState"].startswith("deleted"):
        return
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    failed = out.get("UnsuccessfulFleetDeletions", [])
    if failed:
        raise AssertionError(f"deleting a fleet failed: {failed!r}")


def _tokens(ec2, fleet_ids: list) -> dict:
    """``{fleet id: ClientToken}`` for the fleets DescribeFleets returns among ``fleet_ids``."""
    pages = ec2.get_paginator("describe_fleets").paginate(FleetIds=fleet_ids)
    return {f["FleetId"]: f.get("ClientToken") for page in pages for f in page["Fleets"]}


def _policy(ec2, fleet_id: str):
    return ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"][0].get("ExcessCapacityTerminationPolicy")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 5.0)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFleet replays the first fleet, unchanged, for a reused ClientToken, while requests sent
    with no token are never replayed: each gets a fleet of its own, reported with no token.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateFleet.html
    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    # The SDK fills an absent idempotency token itself; without its handler the request
    # reaches EC2 with no ClientToken at all.
    ec2.meta.events.unregister("before-parameter-build", generate_idempotent_uuid)
    tag = [{"Key": "sim2real", "Value": CHECK}]

    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-fleet-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    _shaped(lt_id, r"lt-[0-9a-f]{8,17}", "CreateLaunchTemplate's LaunchTemplateId")

    def request(**extra) -> dict:
        return dict(
            LaunchTemplateConfigs=[{"LaunchTemplateSpecification": {
                "LaunchTemplateId": lt_id, "Version": "$Latest"}}],
            TargetCapacitySpecification={"TotalTargetCapacity": 0,
                                         "DefaultTargetCapacityType": "on-demand"},
            Type="maintain",
            TagSpecifications=[{"ResourceType": "fleet", "Tags": tag}],
            **extra,
        )

    owned: set = set()

    def create(**extra) -> str:
        fleet_id = ec2.create_fleet(**request(**extra))["FleetId"]
        if fleet_id not in owned:
            owned.add(fleet_id)
            ctx.on_cleanup(lambda fid=fleet_id: _delete_fleet(ec2, fid))
        _shaped(fleet_id, _FLEET_ID, "CreateFleet's FleetId")
        return fleet_id

    token = ctx.unique_name("sim2real-fleet-token-")
    first = create(ClientToken=token)
    replay = create(ClientToken=token)
    assert replay == first, "a second CreateFleet with the same ClientToken made a different fleet"

    _wait_for(lambda: _tokens(ec2, [first]), lambda t: first in t,
              budget_s=60, what="the first fleet described")
    policy = _policy(ec2, first)
    assert policy != "no-termination", f"the first fleet already reads policy {policy!r}"
    varied = create(ClientToken=token, ExcessCapacityTerminationPolicy="no-termination")
    assert varied == first, "a reused ClientToken with another policy made a different fleet"
    kept = _policy(ec2, first)
    assert kept == policy, (
        f"the replayed request changed the fleet's policy from {policy!r} to {kept!r}"
    )

    bare_one = create()
    bare_two = create()
    ids = [first, bare_one, bare_two]
    assert len(set(ids)) == 3, "two CreateFleet requests without a ClientToken returned one fleet"

    tokens = _wait_for(lambda: _tokens(ec2, ids), lambda t: set(t) == set(ids),
                       budget_s=60, what="all three fleets described")
    assert tokens[first] == token, "the tokened fleet reads back a ClientToken other than the one sent"
    generated = [tokens[bare_one], tokens[bare_two]]
    assert generated == [None, None], (
        f"fleets created without a token read back ClientTokens {generated!r}; the token EC2 "
        "generates for such a request is not reported"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
