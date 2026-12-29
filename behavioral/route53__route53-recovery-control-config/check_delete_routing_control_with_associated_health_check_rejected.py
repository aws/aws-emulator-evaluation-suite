"""delete-routing-control-with-associated-health-check-rejected."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "delete-routing-control-with-associated-health-check-rejected"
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
    """(code, message) of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """A routing control that a Route 53 RECOVERY_CONTROL health check references cannot be deleted;
    it stays DEPLOYED and the health check keeps it, and once the health check is deleted it can be.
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
    rc_arn = arc.create_routing_control(
        ClusterArn=cluster_arn,
        ControlPanelArn=panel_arn,
        RoutingControlName=ctx.unique_name("sim2real-xsvc-switch-"),
    )["RoutingControl"]["RoutingControlArn"]
    # The association a health check holds clears shortly after the health check is deleted.
    ctx.on_cleanup(
        _remove(lambda: arc.delete_routing_control(RoutingControlArn=rc_arn), ("ConflictException", "ValidationException"))
    )
    _poll(
        lambda: arc.describe_routing_control(RoutingControlArn=rc_arn)["RoutingControl"]["Status"],
        lambda s: s == "DEPLOYED",
        300.0,
        "routing control DEPLOYED",
    )

    hc_id = r53.create_health_check(
        CallerReference=f"sim2real-xsvc-{uuid.uuid4()}",
        HealthCheckConfig={"Type": "RECOVERY_CONTROL", "RoutingControlArn": rc_arn},
    )["HealthCheck"]["Id"]
    ctx.on_cleanup(_remove(lambda: r53.delete_health_check(HealthCheckId=hc_id), (), "NoSuchHealthCheck"))
    _poll(
        lambda: arc.list_associated_route53_health_checks(RoutingControlArn=rc_arn)["HealthCheckIds"],
        lambda ids: ids == [hc_id],
        120.0,
        "health check associated with the routing control",
    )

    code, message = _refusal(lambda: arc.delete_routing_control(RoutingControlArn=rc_arn))
    assert code == "ValidationException", f"deleting a referenced routing control answered {code!r}"
    assert message == "Cannot delete a routing control with associated health checks", (
        f"refusal message was {message!r}"
    )

    kept = arc.describe_routing_control(RoutingControlArn=rc_arn)["RoutingControl"]
    assert kept["Status"] == "DEPLOYED", f"refused delete left the routing control {kept['Status']!r}"
    config = r53.get_health_check(HealthCheckId=hc_id)["HealthCheck"]["HealthCheckConfig"]
    assert (config["Type"], config["RoutingControlArn"]) == ("RECOVERY_CONTROL", rc_arn), (
        f"health check config after the refused delete was {config!r}"
    )

    r53.delete_health_check(HealthCheckId=hc_id)
    _poll(
        lambda: arc.list_associated_route53_health_checks(RoutingControlArn=rc_arn)["HealthCheckIds"],
        lambda ids: ids == [],
        120.0,
        "association cleared after the health check was deleted",
    )
    _remove(lambda: arc.delete_routing_control(RoutingControlArn=rc_arn), ("ValidationException",), budget_s=120.0)()
    _poll(
        lambda: _missing(lambda: arc.describe_routing_control(RoutingControlArn=rc_arn)),
        bool,
        300.0,
        "routing control deleted once no health check references it",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
