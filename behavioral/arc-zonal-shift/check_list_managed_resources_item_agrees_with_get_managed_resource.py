"""list-managed-resources-item-agrees-with-get-managed-resource."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-resources-item-agrees-with-get-managed-resource"
GROUP = "relation"
SERVICES = ["arc-zonal-shift"]

_SHARED = ("appliedWeights", "arn", "autoshifts", "name", "zonalAutoshiftStatus")
_SHIFT_FIELDS = (
    "appliedStatus", "awayFrom", "comment", "expiryTime", "resourceIdentifier", "shiftType",
    "startTime", "zonalShiftId",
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
    """An internal two-zone NLB of this check, once ARC serves it; (arn, name, a zone id)."""
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the shared network offers {len(zones)} zone(s); two are needed"
    name = ctx.unique_name("sim2real-zr-")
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
            return arn, name, sorted(weights)[0]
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


def _listed(arc, arn: str):
    """The ListManagedResources item for ``arn`` across every page, or None."""
    kwargs = {"maxResults": 100}
    for _ in range(50):
        resp = arc.list_managed_resources(**kwargs)
        for item in resp["items"]:
            if item.get("arn") == arn:
                return item
        if not resp.get("nextToken"):
            return None
        kwargs["nextToken"] = resp["nextToken"]
    raise AssertionError("ListManagedResources still issued a nextToken after 50 pages")


def _both_settled(ctx, arc, arn, settled):
    """Get and list views of ``arn`` once both satisfy ``settled``, each read polled."""
    until = _deadline(ctx, 240.0)
    pause = 2.0
    while True:
        got = arc.get_managed_resource(resourceIdentifier=arn)
        item = _listed(arc, arn)
        if item is not None and settled(got) and settled(item):
            return got, item
        if time.monotonic() > until:
            raise AssertionError(
                f"get and list never both settled: get {got.get('appliedWeights')!r} "
                f"{len(got.get('zonalShifts', []))} shift(s), list item {item!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _assert_agree(got, item, phase):
    for field in _SHARED:
        assert got.get(field) == item.get(field), (
            f"{phase}: {field} is {got.get(field)!r} from GetManagedResource but "
            f"{item.get(field)!r} from ListManagedResources"
        )
    got_shifts = {s["zonalShiftId"]: s for s in got["zonalShifts"]}
    listed_shifts = {s["zonalShiftId"]: s for s in item["zonalShifts"]}
    assert sorted(got_shifts) == sorted(listed_shifts), (
        f"{phase}: get holds {len(got_shifts)} zonal shift(s), list {len(listed_shifts)}"
    )
    for sid, s in got_shifts.items():
        for field in _SHIFT_FIELDS:
            assert s.get(field) == listed_shifts[sid].get(field), (
                f"{phase}: zonal shift {field} is {s.get(field)!r} from get but "
                f"{listed_shifts[sid].get(field)!r} from list"
            )
    assert set(item["availabilityZones"]) == set(got["appliedWeights"]), (
        f"{phase}: listed availabilityZones {item['availabilityZones']!r} are not the zones "
        f"weighted by get {sorted(got['appliedWeights'])!r}"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one managed resource, its ListManagedResources item and GetManagedResource agree on
    appliedWeights, arn, autoshifts, name, zonalAutoshiftStatus and zonalShifts, during and after a shift.
    """
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    arn, name, away_from = _managed_nlb(ctx, elbv2, arc)

    shift = arc.start_zonal_shift(
        resourceIdentifier=arn, awayFrom=away_from, expiresIn="1h", comment="sim2real relation shift"
    )
    shift_id = shift["zonalShiftId"]
    ctx.on_cleanup(lambda s=shift_id: _cancel_unless_ended(arc, s, arn))
    assert isinstance(shift_id, str) and len(shift_id) >= 6, f"zonalShiftId has shape {shift_id!r}"

    def shifted(view):
        return view.get("appliedWeights", {}).get(away_from) == 0.0 and any(
            s["zonalShiftId"] == shift_id for s in view.get("zonalShifts", [])
        )

    got, item = _both_settled(ctx, arc, arn, shifted)
    _assert_agree(got, item, "while shifted")
    assert got["arn"] == arn, "GetManagedResource names another resource"
    assert got["name"] == name, f"name {got['name']!r}, expected the load balancer's {name!r}"
    mine = [s for s in got["zonalShifts"] if s["zonalShiftId"] == shift_id][0]
    assert mine["awayFrom"] == away_from, f"awayFrom {mine['awayFrom']!r}, expected {away_from!r}"
    assert mine["comment"] == "sim2real relation shift", f"comment {mine['comment']!r}"
    assert mine["appliedStatus"] == "APPLIED", f"the only shift has appliedStatus {mine['appliedStatus']!r}"

    canceled = arc.cancel_zonal_shift(zonalShiftId=shift_id)
    assert canceled["status"] == "CANCELED", f"cancel reported status {canceled['status']!r}"

    def restored(view):
        return view.get("appliedWeights", {}).get(away_from) == 1.0 and not any(
            s["zonalShiftId"] == shift_id for s in view.get("zonalShifts", [])
        )

    got, item = _both_settled(ctx, arc, arn, restored)
    _assert_agree(got, item, "after cancel")
    assert set(got["appliedWeights"].values()) == {1.0}, (
        f"after cancel the weights are {got['appliedWeights']!r}, expected every zone at 1.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
