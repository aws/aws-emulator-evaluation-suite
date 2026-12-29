"""deleted-routing-control-not-found-on-data-plane-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-routing-control-not-found-on-data-plane-rejected"
GROUP = "lifecycle"
SERVICES = ["route53-recovery-cluster"]


def _refusal(fn):
    """Run ``fn`` and return the (code, message) it is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _until(read, done, what, budget_s=300.0, pause_s=2.0):
    """Re-read until ``done(value)`` holds and return that value; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _delete_until_gone(delete, describe, what, budget_s=600.0):
    """Delete, retrying a refusal while dependants are still going away, then wait for not-found."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    else:
        raise AssertionError(f"{what} was still refusing deletion after 10 attempts")
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still present {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _own_cluster(ctx, cfg):
    """A new cluster of this check's own, DEPLOYED, with its default control panel's ARN."""
    name = ctx.unique_name("sim2real-behav-arc-")
    arn = cfg.create_cluster(ClusterName=name, Tags={"sim2real": CHECK})["Cluster"]["ClusterArn"]
    ctx.on_cleanup(
        lambda a=arn: _delete_until_gone(
            lambda: cfg.delete_cluster(ClusterArn=a),
            lambda: cfg.describe_cluster(ClusterArn=a),
            "the cluster",
        )
    )
    cluster = _until(
        lambda: cfg.describe_cluster(ClusterArn=arn)["Cluster"],
        lambda c: c["Status"] == "DEPLOYED" and c.get("ClusterEndpoints"),
        "cluster deployment",
        budget_s=900.0,
    )
    _checked_arn(ctx, arn, "cluster")
    panels = cfg.list_control_panels(ClusterArn=arn)["ControlPanels"]
    default = [p["ControlPanelArn"] for p in panels if p.get("DefaultControlPanel")]
    assert len(default) == 1, f"a new cluster should own one default control panel, saw {panels!r}"
    return cluster, _checked_arn(ctx, default[0], "controlpanel")


def _checked_arn(ctx, value, resource):
    """Return ``value`` once it reads as this account's Route 53 ARC ARN of the ``resource`` path."""
    ident = "[0-9a-z-]{8,64}"
    path = {
        "cluster": f"cluster/{ident}",
        "controlpanel": f"controlpanel/{ident}",
        "routingcontrol": f"controlpanel/{ident}/routingcontrol/{ident}",
        "safetyrule": f"controlpanel/{ident}/safetyrule/{ident}",
    }[resource]
    pattern = rf"arn:aws:route53-recovery-control::{ctx.account}:{path}"
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"a new {resource} ARN does not have the {resource} ARN shape: {value!r}"
    )
    return value


def _data_client(ctx, cluster):
    """A client on the cluster's endpoint in this Region, else its first published endpoint."""
    endpoints = cluster["ClusterEndpoints"]
    chosen = next((e for e in endpoints if e.get("Region") == ctx.region), endpoints[0])
    return ctx.client("route53-recovery-cluster", endpoint_url=ctx.endpoint_url(chosen["Endpoint"]))


def _routing_control(ctx, cfg, cluster_arn, panel_arn, label):
    """A DEPLOYED routing control of this check's own on ``panel_arn``; returns its ARN."""
    name = ctx.unique_name(f"sim2real-behav-{label}-")
    arn = cfg.create_routing_control(
        ClusterArn=cluster_arn, ControlPanelArn=panel_arn, RoutingControlName=name
    )["RoutingControl"]["RoutingControlArn"]
    ctx.on_cleanup(
        lambda a=arn: _delete_until_gone(
            lambda: cfg.delete_routing_control(RoutingControlArn=a),
            lambda: cfg.describe_routing_control(RoutingControlArn=a),
            "a routing control",
        )
    )
    _until(
        lambda: cfg.describe_routing_control(RoutingControlArn=arn)["RoutingControl"]["Status"],
        lambda s: s == "DEPLOYED",
        "routing control deployment",
    )
    return _checked_arn(ctx, arn, "routingcontrol")


def _state(data, arn):
    return data.get_routing_control_state(RoutingControlArn=arn)["RoutingControlState"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """A routing control deleted through the control plane stops existing on the cluster: reads
    and updates of its ARN are refused as not found and the panel no longer lists it, while a
    sibling control on the same panel still reads and updates.
    """
    cfg = ctx.client("route53-recovery-control-config")
    cluster, panel = _own_cluster(ctx, cfg)
    data = _data_client(ctx, cluster)
    doomed = _routing_control(ctx, cfg, cluster["ClusterArn"], panel, "doomed")
    sibling = _routing_control(ctx, cfg, cluster["ClusterArn"], panel, "sibling")

    data.update_routing_control_state(RoutingControlArn=doomed, RoutingControlState="On")
    _until(lambda: _state(data, doomed), lambda s: s == "On", "the doomed control turning On")

    cfg.delete_routing_control(RoutingControlArn=doomed)
    _until(lambda: _exists(cfg, doomed), lambda present: not present, "the control-plane delete")

    expected = ("ResourceNotFoundException", f"Routing Control '{doomed}' not found")
    # The cluster learns of the delete asynchronously; wait until its read refuses the ARN.
    got = _until(
        lambda: _outcome(lambda: data.get_routing_control_state(RoutingControlArn=doomed)),
        lambda outcome: outcome != "served",
        "the data plane dropping the deleted control",
    )
    assert got == expected, f"reading the deleted control gave {got!r}"
    got = _refusal(
        lambda: data.update_routing_control_state(RoutingControlArn=doomed, RoutingControlState="Off")
    )
    assert got == expected, f"updating the deleted control gave {got!r}"

    listed = _until(
        lambda: {
            rc["RoutingControlArn"]
            for rc in data.list_routing_controls(ControlPanelArn=panel)["RoutingControls"]
        },
        lambda arns: doomed not in arns,
        "the panel listing dropping the deleted control",
        budget_s=120.0,
    )
    assert listed == {sibling}, f"after the delete the panel lists {len(listed)} control(s), sibling present: {sibling in listed!r}"

    data.update_routing_control_state(RoutingControlArn=sibling, RoutingControlState="On")
    state = _until(lambda: _state(data, sibling), lambda s: s == "On", "the sibling turning On")
    assert state == "On", f"the sibling control reads {state!r} after its update"


def _exists(cfg, arn):
    try:
        cfg.describe_routing_control(RoutingControlArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _outcome(call):
    """``"served"`` when ``call`` succeeds, else the (code, message) it was refused with."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return "served"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
