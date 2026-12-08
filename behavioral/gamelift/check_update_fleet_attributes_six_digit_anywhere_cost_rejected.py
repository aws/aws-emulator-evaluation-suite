"""update-fleet-attributes-six-digit-anywhere-cost-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-fleet-attributes-six-digit-anywhere-cost-rejected"
GROUP = "validation"
SERVICES = ["gamelift"]

_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'anywhereConfiguration.cost' failed to satisfy constraint: "
    r"Member must satisfy regular expression pattern: ^\d{1,5}(?:\.\d{1,5})?$"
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(15.0, min(cap, (left if left is not None else cap) - 60.0))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _fleet(gl, fleet_id: str) -> dict:
    return gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"][0]


def _delete_fleet_and_wait(gl, fleet_id: str, budget_s: float) -> None:
    gl.delete_fleet(FleetId=fleet_id)
    _poll(lambda: gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"],
          lambda a: a == [], budget_s, f"fleet {fleet_id} gone")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFleetAttributes refuses an Anywhere Cost with six integer digits, beyond the documented
    pattern, and leaves the fleet's cost and description untouched; five digits in the same call apply.
    """
    gl = ctx.client("gamelift")

    location = ctx.unique_name("custom-sim2real-cost-")
    gl.create_location(LocationName=location, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=location), "NotFoundException"))

    fleet_id = gl.create_fleet(
        Name=ctx.unique_name("sim2real-fleet-"),
        Description="sim2real cost before",
        ComputeType="ANYWHERE",
        AnywhereConfiguration={"Cost": "0.75"},
        Locations=[{"Location": location}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FleetAttributes"]["FleetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_fleet_and_wait(gl, fleet_id, 180.0), "NotFoundException"))
    _poll(lambda: _fleet(gl, fleet_id), lambda a: a["Status"] == "ACTIVE",
          _wait_s(ctx, 180.0), "fleet ACTIVE")

    got = _refusal(lambda: gl.update_fleet_attributes(
        FleetId=fleet_id, Description="sim2real cost refused", AnywhereConfiguration={"Cost": "100000"},
    ))
    assert got == ("InvalidRequestException", _PATTERN_REFUSAL), (
        f"a six-digit Anywhere Cost was answered {got!r}"
    )
    unchanged = _fleet(gl, fleet_id)
    seen = (unchanged.get("AnywhereConfiguration"), unchanged.get("Description"))
    assert seen == ({"Cost": "0.75"}, "sim2real cost before"), (
        f"after the refused update the fleet reads cost/description {seen!r}"
    )

    gl.update_fleet_attributes(
        FleetId=fleet_id, Description="sim2real cost applied", AnywhereConfiguration={"Cost": "99999.5"},
    )
    applied = _poll(
        lambda: _fleet(gl, fleet_id),
        lambda a: a.get("AnywhereConfiguration") == {"Cost": "99999.5"},
        _wait_s(ctx, 60.0), "five-digit cost applied",
    )
    assert applied.get("Description") == "sim2real cost applied", (
        f"the accepted update left Description {applied.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
