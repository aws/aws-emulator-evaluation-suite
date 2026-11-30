"""gui-session-research-computer-lifecycle."""
from __future__ import annotations

import re
import time
from urllib.parse import parse_qs, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-research-computer-lifecycle"
GROUP = "gui-session"
SERVICES = ["lightsail"]

_BLUEPRINT = "lfr_ubuntu_1_0"
_OPERATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
# Opening a DCV session on a fresh research computer takes several minutes.
_SESSION_WAIT_S = 900.0


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the runner leaves the check, keeping a reserve for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 120.0))


def _first_zone(ls, region: str) -> str:
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"]
        for r in regions
        if r["name"] == region
        for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert zones, f"GetRegions listed no available zone for {region!r}"
    return zones[0]


def _smallest_research_bundle(ls) -> str:
    bundles = [b for b in ls.get_bundles(appCategory="LfR")["bundles"] if b.get("isActive")]
    assert bundles, "GetBundles listed no active Lightsail for Research bundle"
    return min(bundles, key=lambda b: (b["price"], b["bundleId"]))["bundleId"]


def _settled_then_deleted(ls, name: str) -> None:
    """Wait out pending, delete, and wait until a read no longer finds the computer."""
    deadline = time.monotonic() + 600
    while True:
        try:
            state = ls.get_instance(instanceName=name)["instance"]["state"]["name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state in ("running", "stopped"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"research computer still {state!r} after 600 s")
        time.sleep(2)
    try:
        ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    while True:
        try:
            ls.get_instance(instanceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("research computer still readable after DeleteInstance")
        time.sleep(2)


def _access(ls, name: str, want: str, budget_s: float) -> dict:
    """Poll the session access details until their status is ``want``; raise on a failed one."""
    deadline = time.monotonic() + budget_s
    while True:
        got = ls.create_gui_session_access_details(resourceName=name)
        status = got.get("status")
        if status == want:
            return got
        assert not str(status).startswith("failed"), (
            f"session status became {status!r} while waiting for {want!r}: "
            f"{got.get('failureReason')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"session status still {status!r}, not {want!r}, after {budget_s} s")
        time.sleep(2)


def _operation_outcome(ls, name: str, op_id: str, budget_s: float) -> dict:
    """Poll the resource's operations until ``op_id`` is terminal, and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        ops = ls.get_operations_for_resource(resourceName=name)["operations"]
        mine = [o for o in ops if o["id"] == op_id]
        if mine and mine[0].get("isTerminal"):
            return mine[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"operation not terminal after {budget_s} s (listed: {bool(mine)})")
        time.sleep(2)


def _url_shapes(sessions: list) -> list[tuple]:
    """Each session URL reduced to (scheme, has host, carries authToken), never its value."""
    out = []
    for s in sessions:
        u = urlparse(s.get("url", ""))
        out.append((u.scheme, bool(u.netloc), "authToken" in parse_qs(u.query)))
    return out


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A research computer's GUI session opens to signed https URLs and closes back to none,
    and each StartGUISession and StopGUISession operation it returns ends Succeeded.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-gui-lfr-")
    ls.create_instances(
        instanceNames=[name],
        availabilityZone=_first_zone(ls, ctx.region),
        blueprintId=_BLUEPRINT,
        bundleId=_smallest_research_bundle(ls),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _settled_then_deleted(ls, n))

    ready = _access(ls, name, "notStarted", _budget_s(ctx, _SESSION_WAIT_S))
    sessions = ready["sessions"]
    assert ready["resourceName"] == name, "access details named another resource"
    assert sorted(s["isPrimary"] for s in sessions) == [False, True], (
        f"expected one primary and one secondary session, got {sessions!r}"
    )
    assert [s["url"] for s in sessions] == ["", ""], (
        f"a session that was never started already has URLs: {_url_shapes(sessions)!r}"
    )

    started = ls.start_gui_session(resourceName=name)["operations"]
    assert [(o["operationType"], o["resourceName"]) for o in started] == [
        ("StartGUISession", name)
    ], f"StartGUISession returned operations {[o['operationType'] for o in started]!r}"
    assert _OPERATION_ID.fullmatch(started[0]["id"]), "StartGUISession returned a non-UUID id"
    open_ = _access(ls, name, "started", _budget_s(ctx, _SESSION_WAIT_S))
    shapes = _url_shapes(open_["sessions"])
    assert shapes == [("https", True, True)] * 2, (
        f"an open session's URLs have shapes (scheme, host, authToken) {shapes!r}"
    )
    op = _operation_outcome(ls, name, started[0]["id"], _budget_s(ctx, 300))
    assert (op["operationType"], op["status"]) == ("StartGUISession", "Succeeded"), (
        f"the start operation ended {op['operationType']!r} {op['status']!r}"
    )

    stopped = ls.stop_gui_session(resourceName=name)["operations"]
    assert [(o["operationType"], o["resourceName"]) for o in stopped] == [
        ("StopGUISession", name)
    ], f"StopGUISession returned operations {[o['operationType'] for o in stopped]!r}"
    assert _OPERATION_ID.fullmatch(stopped[0]["id"]), "StopGUISession returned a non-UUID id"
    closed = _access(ls, name, "stopped", _budget_s(ctx, _SESSION_WAIT_S))
    assert [s["url"] for s in closed["sessions"]] == ["", ""], (
        f"a closed session still has URLs: {_url_shapes(closed['sessions'])!r}"
    )
    op = _operation_outcome(ls, name, stopped[0]["id"], _budget_s(ctx, 300))
    assert (op["operationType"], op["status"]) == ("StopGUISession", "Succeeded"), (
        f"the stop operation ended {op['operationType']!r} {op['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
