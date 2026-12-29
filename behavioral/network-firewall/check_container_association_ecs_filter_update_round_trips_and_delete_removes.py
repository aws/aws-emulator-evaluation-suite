"""container-association-ecs-filter-update-round-trips-and-delete-removes."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-association-ecs-filter-update-round-trips-and-delete-removes"
GROUP = "container-association"
SERVICES = ["network-firewall"]

_MISMATCH = "resource ARN is invalid, parameter: [Update token does not match.]"
#: A container association can take minutes to settle after a create, update or delete.
_SETTLE_S = 900.0


def _wait(ctx, what, probe, budget_s=_SETTLE_S):
    """Poll ``probe()`` every 2 s until it returns truthy; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _describe(nfw, name):
    """The association's description, or None once it no longer exists."""
    try:
        return nfw.describe_container_association(ContainerAssociationName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _settled(nfw, name):
    """The description once the association is ACTIVE; a failure-free poll target."""
    read = _describe(nfw, name)
    assert read is not None, f"association {name} disappeared while settling"
    return read if read["Status"] == "ACTIVE" else None


def _listed(nfw, name):
    pages = nfw.get_paginator("list_container_associations").paginate()
    return any(a["Name"] == name for p in pages for a in p["ContainerAssociations"])


def _drop_association(ctx, nfw, name):
    """Delete the association, waiting out a pending change first, until a read finds none."""
    def undo():
        read = _describe(nfw, name)
        if read is None:
            return
        if read["Status"] in ("CREATING", "UPDATING"):
            _wait(ctx, f"{name} to settle", lambda: _settled(nfw, name))
        if read["Status"] != "DELETING":
            try:
                nfw.delete_container_association(ContainerAssociationName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _wait(ctx, f"{name} to be deleted", lambda: _describe(nfw, name) is None)
    return undo


def _drop_cluster(ecs, arn):
    def undo():
        try:
            ecs.delete_cluster(cluster=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise
    return undo


def _filters(read):
    configs = read["ContainerMonitoringConfigurations"]
    assert len(configs) == 1, f"expected one monitoring configuration, got {len(configs)}"
    return configs[0]["ClusterArn"], [(f["Key"], f["Value"]) for f in
                                      configs[0].get("AttributeFilters", [])]


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An ECS container association reads back its cluster and filter; an update with its read token
    replaces the filter, one with a token never issued is refused (InvalidRequestException), and a
    delete leaves it unreadable (ResourceNotFoundException).

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateContainerAssociation.html
    """
    nfw = ctx.client("network-firewall")
    ecs = ctx.client("ecs")
    cluster_name = ctx.unique_name("sim2real-nfwcacl-")
    name = ctx.unique_name("sim2real-nfwca-")

    cluster_arn = ecs.create_cluster(
        clusterName=cluster_name, tags=[{"key": "sim2real", "value": cluster_name}],
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_drop_cluster(ecs, cluster_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_name)}",
        cluster_arn,
    ), f"the created cluster's ARN is {cluster_arn!r}"

    first = [{"Key": "ecs.os-type", "Value": "linux"}]
    ctx.on_cleanup(_drop_association(ctx, nfw, name))
    created = nfw.create_container_association(
        ContainerAssociationName=name, Type="ECS", Description="linux container instances",
        ContainerMonitoringConfigurations=[{"ClusterArn": cluster_arn, "AttributeFilters": first}],
        Tags=[{"Key": "sim2real", "Value": name}])
    assert created["Status"] in ("CREATING", "ACTIVE"), f"create answered {created['Status']!r}"
    arn = created["ContainerAssociationArn"]
    assert arn == (f"arn:aws:network-firewall:{ctx.region}:{ctx.account}:"
                   f"container-association/{name}"), (
        f"the association ARN has an unexpected shape: {arn.rsplit(':', 1)[-1]!r}"
    )

    read = _wait(ctx, "the association to become ACTIVE", lambda: _settled(nfw, name))
    assert read["Type"] == "ECS", f"type read back as {read['Type']!r}"
    assert read.get("Description") == "linux container instances", f"{read.get('Description')!r}"
    assert _filters(read) == (cluster_arn, [("ecs.os-type", "linux")]), (
        f"cluster and filter read back as {_filters(read)[1]!r} on the cluster sent: "
        f"{_filters(read)[0] == cluster_arn}"
    )
    _wait(ctx, "the association to be listed", lambda: _listed(nfw, name))

    token = read["UpdateToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 1024, (
        f"the association read answered update token {token!r}"
    )
    updated = nfw.update_container_association(
        ContainerAssociationName=name, Type="ECS", UpdateToken=token,
        ContainerMonitoringConfigurations=[{"ClusterArn": cluster_arn, "AttributeFilters": [
            {"Key": "ecs.os-type", "Value": "windows"}]}])
    assert updated["Status"] in ("UPDATING", "ACTIVE"), f"update answered {updated['Status']!r}"
    after = _wait(ctx, "the update to settle", lambda: _settled(nfw, name))
    assert _filters(after)[1] == [("ecs.os-type", "windows")], (
        f"after the update the filter reads {_filters(after)[1]!r}"
    )

    unissued = str(uuid.uuid4())
    stale = _refusal(lambda: nfw.update_container_association(
        ContainerAssociationName=name, Type="ECS", UpdateToken=unissued,
        ContainerMonitoringConfigurations=[{"ClusterArn": cluster_arn, "AttributeFilters": first}]))
    assert stale == ("InvalidRequestException", _MISMATCH), (
        f"an update with a token never issued answered {stale!r}"
    )
    kept = _settled(nfw, name)
    assert kept is not None and _filters(kept)[1] == [("ecs.os-type", "windows")], (
        "the refused update changed the association's filter or state"
    )

    nfw.delete_container_association(ContainerAssociationArn=arn)
    _wait(ctx, "the association to be deleted", lambda: _describe(nfw, name) is None)
    gone = _refusal(lambda: nfw.describe_container_association(ContainerAssociationArn=arn))
    assert gone == ("ResourceNotFoundException", f"Container association '{name}' does not exist"), (
        f"reading it by ARN answered {gone!r}"
    )
    _wait(ctx, "the association to leave the list", lambda: not _listed(nfw, name))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
