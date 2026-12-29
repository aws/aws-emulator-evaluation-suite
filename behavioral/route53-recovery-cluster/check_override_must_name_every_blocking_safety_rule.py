"""override-must-name-every-blocking-safety-rule."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "override-must-name-every-blocking-safety-rule"
GROUP = "safety-rules"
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


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """With two assertion rules each forbidding a control's move to Off, overriding one rule still
    leaves the update refused by the other; overriding both ARNs together lets it through.

    Reference: https://docs.aws.amazon.com/r53recovery/latest/dg/routing-control.override-safety-rule.html
    """
    cfg = ctx.client("route53-recovery-control-config")
    cluster_arn, panel_arn = _own_cluster(ctx, cfg)
    arc = _data_client(ctx, cfg, cluster_arn)

    hub = _own_control(ctx, cfg, cluster_arn, panel_arn, "hub")
    east = _own_control(ctx, cfg, cluster_arn, panel_arn, "east")
    west = _own_control(ctx, cfg, cluster_arn, panel_arn, "west")
    assert len({hub, east, west}) == 3, "three routing controls must have three distinct ARNs"
    arc.update_routing_control_states(
        UpdateRoutingControlStateEntries=[
            {"RoutingControlArn": hub, "RoutingControlState": "On"},
            {"RoutingControlArn": east, "RoutingControlState": "Off"},
            {"RoutingControlArn": west, "RoutingControlState": "Off"},
        ]
    )
    for arn, want in ((hub, "On"), (east, "Off"), (west, "Off")):
        _settle(arc, arn, want)

    # Each rule keeps at least one of its pair On; hub is the only On control in both pairs.
    east_rule = _own_assertion(ctx, cfg, panel_arn, [hub, east])
    west_rule = _own_assertion(ctx, cfg, panel_arn, [hub, west])
    assert east_rule != west_rule, "two safety rules must have distinct ARNs"
    both = [east_rule, west_rule]

    # A rule reported DEPLOYED may reach the data plane a little later: an update that slips
    # through before enforcement is put back (overriding both rules) and tried again.
    refused = None
    for _ in range(10):
        try:
            arc.update_routing_control_state(
                RoutingControlArn=hub, RoutingControlState="Off", SafetyRulesToOverride=[east_rule]
            )
        except ClientError as exc:
            refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            break
        arc.update_routing_control_state(
            RoutingControlArn=hub, RoutingControlState="On", SafetyRulesToOverride=both
        )
        _settle(arc, hub, "On")
        time.sleep(2)
    assert refused is not None, "overriding only one of two blocking rules was never refused"
    expected = (
        "Can't update the routing control state because of a configured safety rule: "
        '"At least 1 routing control must be On." To override the rule and change the state, '
        "see the guidance for AllowSafetyRulesOverride in the Route 53 ARC Developer Guide. "
        f"\nRouting control: [{hub}] \nSafety rule: {west_rule}"
    )
    assert refused == ("ValidationException", expected), (
        f"override of one rule: expected the other rule to refuse, got {refused!r}"
    )
    held = _state_of(arc, hub)
    assert held == "On", f"refused update must leave the control On, read {held!r}"

    arc.update_routing_control_state(
        RoutingControlArn=hub, RoutingControlState="Off", SafetyRulesToOverride=both
    )
    assert _settle(arc, hub, "Off") == "Off"
    listed = _poll(
        lambda: _listed_states(arc, panel_arn),
        lambda m: m.get(hub) == "Off",
        "listed state Off",
        90.0,
    )
    assert (listed.get(east), listed.get(west)) == ("Off", "Off"), (
        f"the other controls must stay Off, listed {listed.get(east)!r}, {listed.get(west)!r}"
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


def _own_assertion(ctx, cfg, panel_arn, controls):
    """An assertion rule: at least one of ``controls`` stays On. Returns its ARN once DEPLOYED."""
    rule = cfg.create_safety_rule(
        AssertionRule={
            "Name": ctx.unique_name("sim2real-keep1-"),
            "ControlPanelArn": panel_arn,
            "AssertedControls": controls,
            "WaitPeriodMs": 5000,
            "RuleConfig": {"Type": "ATLEAST", "Threshold": 1, "Inverted": False},
        },
        Tags={"sim2real": CHECK},
    )["AssertionRule"]["SafetyRuleArn"]
    ctx.on_cleanup(
        lambda a=rule: _delete_and_wait(
            lambda: cfg.delete_safety_rule(SafetyRuleArn=a),
            lambda: cfg.describe_safety_rule(SafetyRuleArn=a),
            f"safety rule {a}",
        )
    )
    _arc_arn(ctx, rule, re.escape(panel_arn.split(":", 5)[5]) + "/safetyrule/" + _ID)
    _poll(
        lambda: cfg.describe_safety_rule(SafetyRuleArn=rule)["AssertionRule"]["Status"],
        lambda s: s == "DEPLOYED",
        "assertion rule DEPLOYED",
        budget_s=180.0,
    )
    return rule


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
