"""update-routing-control-states-duplicate-entry-conflict-rejected."""
from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-routing-control-states-duplicate-entry-conflict-rejected"
GROUP = "batch-update"
SERVICES = ["route53-recovery-cluster"]

_RC_ARN = re.compile(r"arn:[^:]+:route53-recovery-control::(\d+):controlpanel/([0-9a-f]+)/routingcontrol/([0-9a-f]+)")


def _left(ctx, cap: float) -> float:
    """Seconds a wait may use: ``cap``, held under what the check budget still allows."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _retry_delete(delete, *, attempts: int = 10) -> None:
    """Call ``delete`` until it succeeds or the resource is not found, backing off while a child
    resource is still being removed; any other refusal, or the last one, raises."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException") or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_cluster(cfg, arn: str, budget_s: float) -> None:
    """Delete the cluster once its routing controls are gone, then wait until it reads absent."""
    _retry_delete(lambda: cfg.delete_cluster(ClusterArn=arn))
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cfg.describe_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still present {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _own_cluster(ctx, cfg):
    """A new cluster for this check alone; returns its endpoints and default control panel."""
    name = ctx.unique_name("sim2real-arc-")
    arn = cfg.create_cluster(ClusterName=name, Tags={"sim2real": CHECK})["Cluster"]["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove_cluster(cfg, a, _left(ctx, 240.0)))
    assert re.fullmatch(rf"arn:[^:]+:route53-recovery-control::{ctx.account}:cluster/[0-9a-f-]+", arn), (
        f"CreateCluster returned an ARN of unexpected form: {arn!r}"
    )
    deadline = time.monotonic() + _left(ctx, 300.0)
    while True:
        cluster = cfg.describe_cluster(ClusterArn=arn)["Cluster"]
        if cluster["Status"] == "DEPLOYED":
            break
        assert time.monotonic() < deadline, f"cluster status stayed {cluster['Status']!r}"
        time.sleep(2.0)
    panels = cfg.list_control_panels(ClusterArn=arn)["ControlPanels"]
    default = [p["ControlPanelArn"] for p in panels if p.get("DefaultControlPanel")]
    assert len(default) == 1, f"expected one default control panel, got {len(default)}"
    endpoints = cluster["ClusterEndpoints"]
    for e in endpoints:
        region, url = e["Region"], urlsplit(e["Endpoint"])
        assert re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]+", region), f"endpoint Region {region!r} is not a Region name"
        assert url.scheme == "https" and region in (url.hostname or "").split("."), (
            f"endpoint {e['Endpoint']!r} is not an https URL whose host names its Region {region!r}"
        )
    return arn, endpoints, default[0]


def _routing_control(ctx, cfg, cluster_arn: str, panel_arn: str) -> str:
    """A routing control of this check in ``panel_arn``, polled until DEPLOYED."""
    rc = cfg.create_routing_control(
        ClusterArn=cluster_arn, ControlPanelArn=panel_arn,
        RoutingControlName=ctx.unique_name("sim2real-rc-"),
    )["RoutingControl"]["RoutingControlArn"]
    ctx.on_cleanup(lambda a=rc: _retry_delete(lambda: cfg.delete_routing_control(RoutingControlArn=a)))
    assert rc.startswith(panel_arn + "/routingcontrol/"), f"routing control ARN {rc!r} not under its panel"
    deadline = time.monotonic() + _left(ctx, 180.0)
    while cfg.describe_routing_control(RoutingControlArn=rc)["RoutingControl"]["Status"] != "DEPLOYED":
        assert time.monotonic() < deadline, "routing control never reached DEPLOYED"
        time.sleep(2.0)
    return rc


def _state_becomes(ctx, client, rc: str, want: str) -> None:
    """Poll GetRoutingControlState until it reads ``want``; raise with the last value otherwise."""
    deadline = time.monotonic() + _left(ctx, 60.0)
    while True:
        got = client.get_routing_control_state(RoutingControlArn=rc)["RoutingControlState"]
        if got == want:
            return
        assert time.monotonic() < deadline, f"routing control state stayed {got!r}, wanted {want!r}"
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """UpdateRoutingControlStates naming one routing control twice is refused with ConflictException
    and applies none of its entries, while the same batch with each control named once succeeds.
    """
    cfg = ctx.client("route53-recovery-control-config")
    cluster_arn, endpoints, panel = _own_cluster(ctx, cfg)
    local = [e for e in endpoints if e["Region"] == ctx.region] or endpoints
    data = ctx.client("route53-recovery-cluster", endpoint_url=local[0]["Endpoint"], region=local[0]["Region"])

    first = _routing_control(ctx, cfg, cluster_arn, panel)
    second = _routing_control(ctx, cfg, cluster_arn, panel)
    parts = _RC_ARN.fullmatch(second)
    assert parts and parts.group(1) == ctx.account, f"routing control ARN of unexpected form: {second!r}"

    data.update_routing_control_states(UpdateRoutingControlStateEntries=[
        {"RoutingControlArn": first, "RoutingControlState": "On"},
        {"RoutingControlArn": second, "RoutingControlState": "On"},
    ])
    _state_becomes(ctx, data, first, "On")
    _state_becomes(ctx, data, second, "On")

    legal = [
        {"RoutingControlArn": first, "RoutingControlState": "Off"},
        {"RoutingControlArn": second, "RoutingControlState": "Off"},
    ]
    doubled = legal + [{"RoutingControlArn": second, "RoutingControlState": "On"}]
    got = _refusal(lambda: data.update_routing_control_states(UpdateRoutingControlStateEntries=doubled))
    toggle = parts.group(2) + parts.group(3)
    assert got == ("ConflictException", f"Update batch contains multiple occurrences of ToggleId({toggle})"), (
        f"a batch naming one routing control twice answered {got!r}"
    )

    listed = {}
    for page in data.get_paginator("list_routing_controls").paginate(ControlPanelArn=panel):
        for rc in page["RoutingControls"]:
            listed[rc["RoutingControlArn"]] = rc["RoutingControlState"]
    assert (listed.get(first), listed.get(second)) == ("On", "On"), (
        f"the refused batch changed state: listed {listed.get(first)!r}, {listed.get(second)!r}"
    )
    for rc in (first, second):
        now = data.get_routing_control_state(RoutingControlArn=rc)["RoutingControlState"]
        assert now == "On", f"a refused batch entry was applied: state reads {now!r}"

    data.update_routing_control_states(UpdateRoutingControlStateEntries=legal)
    _state_becomes(ctx, data, first, "Off")
    _state_becomes(ctx, data, second, "Off")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
