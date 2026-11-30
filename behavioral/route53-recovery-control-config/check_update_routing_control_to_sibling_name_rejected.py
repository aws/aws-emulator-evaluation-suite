"""update-routing-control-to-sibling-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-routing-control-to-sibling-name-rejected"
GROUP = "validation"
SERVICES = ["route53-recovery-control-config"]

_DEPLOY_BUDGET_S = 600.0
_GONE_BUDGET_S = 300.0
_NOT_FOUND = "ResourceNotFoundException"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait_status(read, key, want, budget_s=_DEPLOY_BUDGET_S):
    """Poll ``read()[key]`` until its Status is ``want``; return that body."""
    deadline = time.monotonic() + budget_s
    while True:
        body = read()[key]
        if body["Status"] == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{key} still {body['Status']!r}, not {want!r}, after {budget_s}s")
        time.sleep(2.0)


def _wait_gone(read, budget_s=_GONE_BUDGET_S):
    """Poll ``read()`` until it answers not found; return that error's message."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return exc.response["Error"].get("Message")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after its delete")
        time.sleep(2.0)


def _remover(read, key, delete):
    """Teardown: wait for the resource to settle as DEPLOYED, delete it, wait until it is gone."""

    def remove() -> None:
        try:
            _wait_status(read, key, "DEPLOYED")
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return
            raise
        _wait_gone(read)

    return remove


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:route53-arc-cluster")
def run(ctx) -> None:
    """Renaming a routing control to a name its control panel already holds is refused and changes
    nothing, while a name held only in another control panel is accepted; once the holder is
    deleted, the same rename succeeds, so names are unique per control panel.

    Reference: https://docs.aws.amazon.com/recovery-cluster/latest/api/routingcontrol.html
    """
    arc = ctx.client("route53-recovery-control-config")
    marker = {"sim2real": CHECK}

    cluster_arn = arc.create_cluster(
        ClusterName=ctx.unique_name("sim2real-arc-sib-"), Tags=marker
    )["Cluster"]["ClusterArn"]
    ctx.on_cleanup(_remover(lambda: arc.describe_cluster(ClusterArn=cluster_arn), "Cluster",
                            lambda: arc.delete_cluster(ClusterArn=cluster_arn)))
    _wait_status(lambda: arc.describe_cluster(ClusterArn=cluster_arn), "Cluster", "DEPLOYED")

    panels = []
    for label in ("home", "away"):
        arn = arc.create_control_panel(
            ClusterArn=cluster_arn, ControlPanelName=ctx.unique_name(f"sim2real-arc-{label}-"),
            Tags=marker,
        )["ControlPanel"]["ControlPanelArn"]
        ctx.on_cleanup(_remover(lambda a=arn: arc.describe_control_panel(ControlPanelArn=a),
                                "ControlPanel",
                                lambda a=arn: arc.delete_control_panel(ControlPanelArn=a)))
        panels.append(arn)
    home, away = panels

    controls = {}
    for label, panel in (("keeper", home), ("mover", home), ("remote", away)):
        name = ctx.unique_name(f"sim2real-arc-{label}-")
        arn = arc.create_routing_control(
            ClusterArn=cluster_arn, ControlPanelArn=panel, RoutingControlName=name
        )["RoutingControl"]["RoutingControlArn"]
        ctx.on_cleanup(_remover(lambda a=arn: arc.describe_routing_control(RoutingControlArn=a),
                                "RoutingControl",
                                lambda a=arn: arc.delete_routing_control(RoutingControlArn=a)))
        controls[label] = (arn, name)
    for arn, _ in controls.values():
        _wait_status(lambda a=arn: arc.describe_routing_control(RoutingControlArn=a),
                     "RoutingControl", "DEPLOYED")

    keeper_arn, keeper_name = controls["keeper"]
    mover_arn, mover_name = controls["mover"]
    remote_arn, remote_name = controls["remote"]
    keeper_id = keeper_arn.rsplit("/", 1)[1]
    describe_mover = lambda: arc.describe_routing_control(RoutingControlArn=mover_arn)  # noqa: E731

    got = _refusal(lambda: arc.update_routing_control(
        RoutingControlArn=mover_arn, RoutingControlName=keeper_name))
    want = ("ValidationException",
            f"A routing control with the specified name already exists: {keeper_id}, {keeper_name}")
    assert got == want, f"renaming onto a sibling's name: expected {want!r}, got {got!r}"

    after = describe_mover()["RoutingControl"]
    assert (after["Name"], after["Status"]) == (mover_name, "DEPLOYED"), (
        f"the refused rename changed the control: expected ({mover_name!r}, 'DEPLOYED'), "
        f"got ({after['Name']!r}, {after['Status']!r})"
    )
    listed = [rc["Name"]
              for page in arc.get_paginator("list_routing_controls").paginate(ControlPanelArn=home)
              for rc in page["RoutingControls"]]
    assert sorted(listed) == sorted([keeper_name, mover_name]), (
        f"the home control panel should list exactly its two controls, got {sorted(listed)!r}"
    )

    echoed = arc.update_routing_control(
        RoutingControlArn=mover_arn, RoutingControlName=remote_name)["RoutingControl"]
    assert echoed["Name"] == remote_name, (
        f"a name held only in another control panel was echoed as {echoed['Name']!r}, "
        f"expected {remote_name!r}"
    )
    moved = _wait_status(describe_mover, "RoutingControl", "DEPLOYED")
    assert moved["Name"] == remote_name, (
        f"after the cross-panel rename settled the control reads {moved['Name']!r}, "
        f"expected {remote_name!r}"
    )
    remote = arc.describe_routing_control(RoutingControlArn=remote_arn)["RoutingControl"]
    assert remote["Name"] == remote_name, (
        f"the other panel's control was renamed to {remote['Name']!r}, expected {remote_name!r}"
    )

    arc.delete_routing_control(RoutingControlArn=keeper_arn)
    home_id = home.rsplit("/", 1)[1]
    gone = _wait_gone(lambda: arc.describe_routing_control(RoutingControlArn=keeper_arn))
    expected_gone = f"Routing control {home_id}{keeper_id} does not exist in control panel {home_id}"
    assert gone == expected_gone, (
        f"reading the deleted holder: expected {expected_gone!r}, got {gone!r}"
    )

    reclaimed = arc.update_routing_control(
        RoutingControlArn=mover_arn, RoutingControlName=keeper_name)["RoutingControl"]
    assert reclaimed["Name"] == keeper_name, (
        f"the freed name was echoed as {reclaimed['Name']!r}, expected {keeper_name!r}"
    )
    final = _wait_status(describe_mover, "RoutingControl", "DEPLOYED")
    assert final["Name"] == keeper_name, (
        f"once its holder was deleted the rename should stick: got {final['Name']!r}, "
        f"expected {keeper_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
