"""batch-update-with-unknown-routing-control-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-with-unknown-routing-control-rejected"
GROUP = "batch-updates"
SERVICES = ["route53-recovery-cluster"]


_ID = r"[A-Za-z0-9-]+"


def _arc_arn(ctx, arn, tail):
    """Fullmatch ``arn`` against the documented recovery-control ARN form in this account, whose
    Region field is empty, with the resource part matching the regex ``tail``."""
    pattern = rf"arn:aws[a-z-]*:route53-recovery-control::{re.escape(ctx.account)}:{tail}"
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"ARN {arn!r} is not of the form {pattern}"
    )
    return arn


def _sibling_arn(arn):
    """The same ARN with each character of the routing control id moved to the next one in its
    class (digit or letter), so the id keeps its length and alphabet but names nothing."""
    head, sep, rid = arn.rpartition("/routingcontrol/")
    assert sep and rid, f"routing control ARN has no routingcontrol segment: {arn!r}"
    moved = []
    for ch in rid:
        if ch.isdigit():
            moved.append(str((int(ch) + 1) % 10))
        elif ch.islower():
            moved.append(chr((ord(ch) - 97 + 1) % 26 + 97))
        elif ch.isupper():
            moved.append(chr((ord(ch) - 65 + 1) % 26 + 65))
        else:
            moved.append(ch)
    return head + sep + "".join(moved)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """UpdateRoutingControlStates naming one routing control that does not exist is refused with
    ResourceNotFoundException and applies none of its entries; the batch without it applies.
    """
    cfg = ctx.client("route53-recovery-control-config")
    cluster_arn, panel_arn = _own_cluster(ctx, cfg)
    arc = _data_client(ctx, cfg, cluster_arn)

    first = _own_control(ctx, cfg, cluster_arn, panel_arn, "first")
    second = _own_control(ctx, cfg, cluster_arn, panel_arn, "second")
    for arn in (first, second):
        arc.update_routing_control_state(RoutingControlArn=arn, RoutingControlState="Off")
        _settle(arc, arn, "Off")

    ghost = _sibling_arn(second)
    assert first != second, "two routing controls must have distinct ARNs"
    assert ghost not in (first, second) and len(ghost) == len(second), f"bad sibling ARN {ghost!r}"
    entries = [
        {"RoutingControlArn": first, "RoutingControlState": "On"},
        {"RoutingControlArn": ghost, "RoutingControlState": "On"},
        {"RoutingControlArn": second, "RoutingControlState": "On"},
    ]
    got = _refusal(lambda: arc.update_routing_control_states(UpdateRoutingControlStateEntries=entries))
    assert got == ("ResourceNotFoundException", "One or more resources not found"), (
        f"batch naming an unknown routing control: got {got!r}"
    )
    # Three consecutive reads: the refused batch moved neither real control.
    for _ in range(3):
        listed = _listed_states(arc, panel_arn)
        assert (listed.get(first), listed.get(second)) == ("Off", "Off"), (
            f"refused batch must change nothing, listed {listed.get(first)!r}, {listed.get(second)!r}"
        )
        assert ghost not in listed, "the unknown routing control must not appear in the panel"

    arc.update_routing_control_states(
        UpdateRoutingControlStateEntries=[entries[0], entries[2]]
    )
    assert (_settle(arc, first, "On"), _settle(arc, second, "On")) == ("On", "On")
    got = _refusal(lambda: arc.get_routing_control_state(RoutingControlArn=ghost))
    assert got == ("ResourceNotFoundException", f"Routing Control '{ghost}' not found"), (
        f"reading the unknown routing control: got {got!r}"
    )


def _poll(read, done, what, budget_s=300.0):
    """Read until ``done(value)`` holds, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _delete_and_wait(delete, describe, what, budget_s=240.0):
    """Delete, then read until not found: a parent is deleted only once this is gone. A
    ConflictException while a dependant is still going away is retried with backoff."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    deleted = False
    while True:
        try:
            if not deleted:
                delete()
                deleted = True
            describe()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} still present {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _own_cluster(ctx, cfg):
    """A new cluster of this check's own, DEPLOYED; returns its ARN and its default panel's ARN."""
    name = ctx.unique_name("sim2real-arc-")
    arn = cfg.create_cluster(ClusterName=name, Tags={"sim2real": CHECK})["Cluster"]["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _drop_cluster(cfg, a))
    _arc_arn(ctx, arn, "cluster/" + _ID)
    _poll(
        lambda: cfg.describe_cluster(ClusterArn=arn)["Cluster"]["Status"],
        lambda s: s == "DEPLOYED",
        "cluster DEPLOYED",
        budget_s=420.0,
    )
    panels = cfg.list_control_panels(ClusterArn=arn)["ControlPanels"]
    defaults = [p["ControlPanelArn"] for p in panels if p.get("DefaultControlPanel")]
    assert len(defaults) == 1, f"expected one default control panel, got {panels!r}"
    return arn, _arc_arn(ctx, defaults[0], "controlpanel/" + _ID)


def _drop_cluster(cfg, arn):
    _delete_and_wait(
        lambda: cfg.delete_cluster(ClusterArn=arn),
        lambda: cfg.describe_cluster(ClusterArn=arn),
        f"cluster {arn}",
    )


def _data_client(ctx, cfg, cluster_arn):
    """A data-plane client on the cluster endpoint the cluster publishes for this Region."""
    endpoints = cfg.describe_cluster(ClusterArn=cluster_arn)["Cluster"]["ClusterEndpoints"]
    local = [e for e in endpoints if e["Region"] == ctx.region]
    assert len(local) == 1, f"expected one cluster endpoint in {ctx.region}, got {endpoints!r}"
    return ctx.client(
        "route53-recovery-cluster",
        endpoint_url=ctx.endpoint_url(local[0]["Endpoint"]),
        region=ctx.region,
    )


def _own_control(ctx, cfg, cluster_arn, panel_arn, label):
    """A new routing control in the given panel, DEPLOYED; deleted after the rules that use it."""
    name = ctx.unique_name(f"sim2real-{label}-")
    arn = cfg.create_routing_control(
        ClusterArn=cluster_arn, ControlPanelArn=panel_arn, RoutingControlName=name
    )["RoutingControl"]["RoutingControlArn"]
    ctx.on_cleanup(
        lambda a=arn: _delete_and_wait(
            lambda: cfg.delete_routing_control(RoutingControlArn=a),
            lambda: cfg.describe_routing_control(RoutingControlArn=a),
            f"routing control {a}",
        )
    )
    _arc_arn(ctx, arn, re.escape(panel_arn.split(":", 5)[5]) + "/routingcontrol/" + _ID)
    _poll(
        lambda: cfg.describe_routing_control(RoutingControlArn=arn)["RoutingControl"]["Status"],
        lambda s: s == "DEPLOYED",
        "routing control DEPLOYED",
        budget_s=180.0,
    )
    return arn


def _state_of(arc, arn):
    return arc.get_routing_control_state(RoutingControlArn=arn)["RoutingControlState"]


def _settle(arc, arn, want):
    """Poll GetRoutingControlState until the control reads ``want``."""
    return _poll(lambda: _state_of(arc, arn), lambda s: s == want, f"state {want}", 90.0)


def _listed_states(arc, panel_arn):
    """Every routing control ListRoutingControls returns for the panel, ARN to state, all pages."""
    states, token = {}, None
    while True:
        page = arc.list_routing_controls(
            ControlPanelArn=panel_arn, **({"NextToken": token} if token else {})
        )
        for rc in page["RoutingControls"]:
            states[rc["RoutingControlArn"]] = rc["RoutingControlState"]
        token = page.get("NextToken")
        if not token:
            return states


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
