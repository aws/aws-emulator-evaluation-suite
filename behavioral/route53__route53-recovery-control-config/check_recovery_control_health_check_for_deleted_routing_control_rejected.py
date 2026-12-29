"""recovery-control-health-check-for-deleted-routing-control-rejected."""
from __future__ import annotations

import re
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "recovery-control-health-check-for-deleted-routing-control-rejected"
GROUP = "cross-service"
SERVICES = ["route53", "route53-recovery-control-config"]


def _poll(read, done, budget_s, what):
    """Read until ``done`` holds, at most ``budget_s`` seconds; raise quoting the last value."""
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {seen!r}")
        time.sleep(2.0)


def _missing(read, code="ResourceNotFoundException"):
    """True once ``read`` is refused with the resource's not-found code."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _remove(delete, waiting_codes, not_found="ResourceNotFoundException", budget_s=300.0):
    """A cleanup that deletes once its children have gone: a refusal in ``waiting_codes`` is retried
    with backoff inside ``budget_s``; not-found means already gone; anything else raises."""

    def go():
        end = time.monotonic() + budget_s
        pause = 2.0
        for _ in range(10):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code not in waiting_codes or time.monotonic() > end:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError(f"delete still refused after 10 attempts within {budget_s}s")

    return go


def _new_cluster(ctx, arc):
    """A cluster of the check's own, DEPLOYED, deleted at the end once its panels are gone."""
    arn = arc.create_cluster(
        ClusterName=ctx.unique_name("sim2real-xsvc-arc-"), Tags={"sim2real": "xsvc"}
    )["Cluster"]["ClusterArn"]
    ctx.on_cleanup(lambda: _drop_cluster(arc, arn))
    _poll(
        lambda: arc.describe_cluster(ClusterArn=arn)["Cluster"]["Status"],
        lambda s: s == "DEPLOYED",
        600.0,
        "cluster DEPLOYED",
    )
    return arn


def _drop_cluster(arc, arn):
    _remove(lambda: arc.delete_cluster(ClusterArn=arn), ("ConflictException", "ValidationException"))()
    _poll(
        lambda: _missing(lambda: arc.describe_cluster(ClusterArn=arn)),
        bool,
        600.0,
        "cluster deleted",
    )


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises, the message without its trailing parenthesized
    request trailer, which varies per request; an acceptance raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], re.sub(r"( \([^()]*\))+$", "", exc.response["Error"]["Message"])
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _health_checks_on(r53, rc_arn):
    """Ids of this account's health checks whose routing control is ``rc_arn``."""
    return [
        hc["Id"]
        for page in r53.get_paginator("list_health_checks").paginate()
        for hc in page["HealthChecks"]
        if hc["HealthCheckConfig"].get("RoutingControlArn") == rc_arn
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """Route 53 refuses a RECOVERY_CONTROL health check naming a deleted routing control, creating none,
    while the same request naming a live sibling creates one that the routing control lists.
    """
    arc = ctx.client("route53-recovery-control-config")
    r53 = ctx.client("route53")

    cluster_arn = _new_cluster(ctx, arc)
    panel_arn = arc.create_control_panel(
        ClusterArn=cluster_arn, ControlPanelName=ctx.unique_name("sim2real-xsvc-panel-")
    )["ControlPanel"]["ControlPanelArn"]
    ctx.on_cleanup(
        _remove(lambda: arc.delete_control_panel(ControlPanelArn=panel_arn), ("ConflictException", "ValidationException"))
    )
    switches = []
    for label in ("live", "gone"):
        arn = arc.create_routing_control(
            ClusterArn=cluster_arn,
            ControlPanelArn=panel_arn,
            RoutingControlName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        )["RoutingControl"]["RoutingControlArn"]
        ctx.on_cleanup(
            _remove(lambda a=arn: arc.delete_routing_control(RoutingControlArn=a), ("ConflictException", "ValidationException"))
        )
        switches.append(arn)
    live_arn, gone_arn = switches
    for arn in switches:
        _poll(
            lambda a=arn: arc.describe_routing_control(RoutingControlArn=a)["RoutingControl"]["Status"],
            lambda s: s == "DEPLOYED",
            300.0,
            "routing control DEPLOYED",
        )

    arc.delete_routing_control(RoutingControlArn=gone_arn)
    _poll(
        lambda: _missing(lambda: arc.describe_routing_control(RoutingControlArn=gone_arn)),
        bool,
        300.0,
        "routing control deleted",
    )

    def create(rc_arn):
        return r53.create_health_check(
            CallerReference=f"sim2real-xsvc-{uuid.uuid4()}",
            HealthCheckConfig={"Type": "RECOVERY_CONTROL", "RoutingControlArn": rc_arn},
        )

    def create_on_gone():
        out = create(gone_arn)
        ctx.on_cleanup(_remove(lambda: r53.delete_health_check(HealthCheckId=out["HealthCheck"]["Id"]), (), "NoSuchHealthCheck"))
        return out

    code, message = _refusal(create_on_gone)
    panel_id = panel_arn.rsplit("/", 1)[1]
    switch_id = gone_arn.rsplit("/", 1)[1]
    assert code == "InvalidInput", f"health check on a deleted routing control answered {code!r}"
    expected = (
        "Route53 couldn't get the specified routing control: Routing control "
        f"{panel_id}{switch_id} does not exist in control panel {panel_id}"
    )
    assert message == expected, f"refusal message was {message!r}"
    assert _health_checks_on(r53, gone_arn) == [], "a health check exists for the deleted routing control"

    hc_id = create(live_arn)["HealthCheck"]["Id"]
    ctx.on_cleanup(_remove(lambda: r53.delete_health_check(HealthCheckId=hc_id), (), "NoSuchHealthCheck"))
    config = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]["HealthCheckConfig"]
    assert (config["Type"], config["RoutingControlArn"]) == ("RECOVERY_CONTROL", live_arn), (
        f"health check on the live routing control read back as {config!r}"
    )
    _poll(
        lambda: arc.list_associated_route53_health_checks(RoutingControlArn=live_arn)["HealthCheckIds"],
        lambda ids: ids == [hc_id],
        120.0,
        "health check associated with the live routing control",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
