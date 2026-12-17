"""list-zonal-shifts-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-zonal-shifts-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["arc-zonal-shift"]

_SHIFTS = 3
_SUMMARY_FIELDS = (
    "awayFrom", "comment", "expiryTime", "resourceIdentifier", "shiftType", "startTime", "status",
)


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
    """An internal NLB of this check across two zones, polled until ARC serves it; (arn, zone id)."""
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the shared network offers {len(zones)} zone(s); two are needed"
    name = ctx.unique_name("sim2real-zs-")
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
    """Cancel a shift; a conflict counts as done only once a read shows it is no longer ACTIVE."""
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


def _start_shift(ctx, arc, resource: str, away_from: str, comment: str) -> str:
    """Start a shift, retrying the conflict a just-canceled shift on the resource can still cause."""
    for attempt in range(8):
        try:
            shift = arc.start_zonal_shift(
                resourceIdentifier=resource, awayFrom=away_from, expiresIn="1h", comment=comment
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    shift_id = shift["zonalShiftId"]
    ctx.on_cleanup(lambda s=shift_id: _cancel_unless_ended(arc, s, resource))
    assert isinstance(shift_id, str) and len(shift_id) >= 6, f"zonalShiftId has shape {shift_id!r}"
    assert shift["status"] == "ACTIVE", f"a started shift reported status {shift['status']!r}"
    return shift_id


def _walk(arc, resource: str, page_size: int):
    """Every page of the resource's CANCELED shifts at ``page_size``, following nextToken to its end."""
    pages = []
    kwargs = {"resourceIdentifier": resource, "status": "CANCELED", "maxResults": page_size}
    for _ in range(50):
        resp = arc.list_zonal_shifts(**kwargs)
        pages.append(resp["items"])
        token = resp.get("nextToken")
        if not token:
            return pages
        kwargs["nextToken"] = token
    raise AssertionError(f"ListZonalShifts still issued a nextToken after 50 pages of {page_size}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListZonalShifts paged one item at a time returns pages whose concatenation is the unpaged
    list for the resource: every canceled shift exactly once, each summary unchanged by paging.
    """
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    resource, away_from = _managed_nlb(ctx, elbv2, arc)

    started = []
    for i in range(_SHIFTS):
        shift_id = _start_shift(ctx, arc, resource, away_from, f"sim2real paging shift {i}")
        canceled = arc.cancel_zonal_shift(zonalShiftId=shift_id)
        assert canceled["status"] == "CANCELED", (
            f"canceling shift {i} reported status {canceled['status']!r}, expected 'CANCELED'"
        )
        started.append(shift_id)

    until = _deadline(ctx, 180.0)
    pause = 2.0
    while True:
        unpaged = [s for page in _walk(arc, resource, 100) for s in page]
        if {s["zonalShiftId"] for s in unpaged} >= set(started):
            break
        if time.monotonic() > until:
            raise AssertionError(
                f"the unpaged CANCELED list holds {len(unpaged)} shift(s), not all {_SHIFTS} started"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    pages = _walk(arc, resource, 1)
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    paged = [s for page in pages for s in page]
    paged_ids = [s["zonalShiftId"] for s in paged]
    assert len(paged_ids) == len(set(paged_ids)), (
        f"paging returned a shift twice: {len(paged_ids)} items, {len(set(paged_ids))} distinct"
    )
    unpaged_ids = [s["zonalShiftId"] for s in unpaged]
    assert len(unpaged_ids) == len(set(unpaged_ids)), (
        f"the unpaged list holds a shift twice: {len(unpaged_ids)} items, {len(set(unpaged_ids))} distinct"
    )
    assert set(paged_ids) == set(unpaged_ids) == set(started), (
        f"paged {len(paged_ids)} and unpaged {len(unpaged_ids)} shift(s) differ from the "
        f"{_SHIFTS} this resource was given"
    )
    assert sum(1 for n in sizes if n) == _SHIFTS, (
        f"expected {_SHIFTS} one-item pages, got page sizes {sizes!r}"
    )

    by_id = {s["zonalShiftId"]: s for s in unpaged}
    for s in paged:
        want = by_id[s["zonalShiftId"]]
        for field in _SUMMARY_FIELDS:
            assert s.get(field) == want.get(field), (
                f"{field} differs between the paged item {s.get(field)!r} and the unpaged "
                f"item {want.get(field)!r}"
            )
        assert s["status"] == "CANCELED", f"a shift listed as CANCELED has status {s['status']!r}"
        assert s["awayFrom"] == away_from, f"awayFrom {s['awayFrom']!r}, expected {away_from!r}"
        assert s["resourceIdentifier"] == resource, "a listed shift names another resource"
    comments = sorted(s["comment"] for s in paged)
    assert comments == sorted(f"sim2real paging shift {i}" for i in range(_SHIFTS)), (
        f"listed comments {comments!r} are not the ones the shifts were started with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
