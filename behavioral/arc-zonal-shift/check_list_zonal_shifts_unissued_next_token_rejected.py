"""list-zonal-shifts-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-zonal-shifts-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["arc-zonal-shift"]

_UNISSUED = "sim2real-never-issued-page-token"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _mutated(token: str) -> str:
    """``token`` with its middle character swapped for another of the same kind: issued-looking, never issued."""
    i = len(token) // 2
    c = token[i]
    if c.isdigit():
        repl = "1" if c == "0" else "0"
    elif c.isupper():
        repl = "B" if c == "A" else "A"
    elif c.islower():
        repl = "b" if c == "a" else "a"
    else:
        repl = "A"
    return token[:i] + repl + token[i + 1:]


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(10.0, min(cap_s, left - 90.0))


def _delete_nlb(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _managed_nlb(ctx, elbv2, arc):
    """An internal NLB of this check in two zones, polled until ARC serves it; (arn, zone id)."""
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the shared network offers {len(zones)} zone(s); two are needed"
    name = ctx.unique_name("sim2real-zt-")
    lb = elbv2.create_load_balancer(
        Name=name,
        Subnets=[net.subnets[z] for z in zones],
        Scheme="internal",
        Type="network",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_nlb(elbv2, a), "LoadBalancerNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:loadbalancer/net/"
        rf"{re.escape(name)}/[0-9a-f]{{16}}",
        arn,
    ), f"CreateLoadBalancer returned LoadBalancerArn {arn!r}, not a network load balancer ARN for {name!r}"
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=arn, Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}]
    )
    until = _deadline(ctx, 600.0)
    weights = {}
    last_code = None
    pause = 2.0
    while True:
        try:
            weights = arc.get_managed_resource(resourceIdentifier=arn)["appliedWeights"]
            last_code = None
        except ClientError as exc:
            # Until ARC registers a new load balancer, GetManagedResource answers it with
            # ResourceNotFoundException or with AccessDeniedException (403); both mean not yet.
            last_code = exc.response["Error"]["Code"]
            if last_code not in ("ResourceNotFoundException", "AccessDeniedException"):
                raise
        if len(weights) == 2:
            return arn, sorted(weights)[0]
        if time.monotonic() > until:
            raise AssertionError(
                f"ARC never served the load balancer; last appliedWeights {weights!r}, "
                f"last error code {last_code!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _cancel_unless_ended(arc, shift_id: str, resource: str) -> None:
    """Cancel a shift; a conflict is accepted only when a read shows the shift is not ACTIVE."""
    try:
        arc.cancel_zonal_shift(zonalShiftId=shift_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
        active = arc.list_zonal_shifts(resourceIdentifier=resource, status="ACTIVE")["items"]
        if any(s["zonalShiftId"] == shift_id for s in active):
            raise


def _started_and_canceled(ctx, arc, resource: str, away_from: str) -> str:
    """One shift on the resource, started and then canceled; its id."""
    for attempt in range(8):
        try:
            shift = arc.start_zonal_shift(
                resourceIdentifier=resource, awayFrom=away_from, expiresIn="30m",
                comment="sim2real token shift",
            )
            break
        except ClientError as exc:
            # The previous shift's cancellation can still hold the resource for a moment.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    shift_id = shift["zonalShiftId"]
    ctx.on_cleanup(lambda s=shift_id: _cancel_unless_ended(arc, s, resource))
    assert isinstance(shift_id, str) and len(shift_id) >= 6, f"zonalShiftId has shape {shift_id!r}"
    for attempt in range(6):
        try:
            done = arc.cancel_zonal_shift(zonalShiftId=shift_id)
            break
        except ClientError as exc:
            # A shift started a moment ago can be answered with AccessDeniedException (403) until it settles.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert done["status"] == "CANCELED", f"cancel reported status {done['status']!r}"
    return shift_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListZonalShifts accepts as nextToken only a token a previous page issued: a token it issued
    returns the next page, and one it never issued, free-form or an issued token with one character
    changed, is refused with ValidationException.
    """
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    resource, away_from = _managed_nlb(ctx, elbv2, arc)
    own = {_started_and_canceled(ctx, arc, resource, away_from) for _ in range(2)}
    query = {"resourceIdentifier": resource, "status": "CANCELED", "maxResults": 1}

    until = _deadline(ctx, 180.0)
    pause = 2.0
    while True:
        first = arc.list_zonal_shifts(**query)
        if first.get("nextToken"):
            break
        if time.monotonic() > until:
            raise AssertionError(
                f"two canceled shifts never paged at maxResults=1; first page {first['items']!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    issued = first["nextToken"]
    assert isinstance(issued, str) and issued, f"nextToken has shape {issued!r}"
    second = arc.list_zonal_shifts(**query, nextToken=issued)
    seen = [s["zonalShiftId"] for s in first["items"] + second["items"]]
    assert sorted(seen) == sorted(own), (
        f"the issued token's two pages hold {len(seen)} shift id(s), not this resource's 2 shifts"
    )

    got = _refusal(lambda: arc.list_zonal_shifts(**query, nextToken=_UNISSUED))
    assert got == ("ValidationException", "Invalid next-token."), f"an unissued nextToken was answered with {got!r}"
    forged = _mutated(issued)
    assert forged != issued and len(forged) == len(issued)
    got = _refusal(lambda: arc.list_zonal_shifts(**query, nextToken=forged))
    assert got == ("ValidationException", "Invalid next-token."), (
        f"an issued nextToken with one character changed was answered with {got!r}"
    )

    again = arc.list_zonal_shifts(**query, nextToken=issued)
    assert [s["zonalShiftId"] for s in again["items"]] == [s["zonalShiftId"] for s in second["items"]], (
        f"the issued token no longer returns its page after the refusal: {again['items']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
