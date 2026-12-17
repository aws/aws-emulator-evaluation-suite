"""serverless-cluster-capacity-above-platform-version-max-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cluster-capacity-above-platform-version-max-rejected"
GROUP = "serverless-platform"
SERVICES = ["neptune"]

_TAG = [{"Key": "sim2real", "Value": "serverless-platform"}]


def _platform_versions(neptune, **params) -> list:
    """Every platform version entry the filter selects, across pages."""
    out, marker = [], None
    while True:
        page = neptune.describe_serverless_v2_platform_versions(
            **params, **({"Marker": marker} if marker else {})
        )
        out.extend(page["ServerlessV2PlatformVersions"])
        marker = page.get("Marker")
        if not marker:
            return out


def _cluster(neptune, cluster_id) -> dict:
    return neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _wait_cluster(ctx, neptune, cluster_id, done, what) -> dict:
    """Poll the cluster until ``done(cluster)`` holds, bounded by the time the check has left."""
    budget = max(60.0, (ctx.time_left() or 1500.0) - 300.0)
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        cluster = _cluster(neptune, cluster_id)
        if done(cluster):
            return cluster
        if time.monotonic() > deadline:
            raise AssertionError(
                f"cluster never reached {what} in {budget:.0f}s; status {cluster['Status']!r}, "
                f"scaling {cluster.get('ServerlessV2ScalingConfiguration')!r}"
            )
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _delete_cluster(ctx, neptune, cluster_id) -> None:
    """Delete the cluster without a final snapshot and wait until it no longer describes."""
    try:
        neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 900.0) - 30.0)
    while True:
        try:
            _cluster(neptune, cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("cluster still describes after its delete; the subnet group stays")
        time.sleep(2.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
    "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """A new serverless cluster runs on the engine's default enabled platform version, and that
    version's MaxCapacity bounds the cluster: a capacity at it is applied, one above it is refused.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/neptune-serverless-using.html
    """
    neptune = ctx.client("neptune")

    defaults = _platform_versions(neptune, Engine="neptune", DefaultOnly=True)
    assert len(defaults) == 1, f"expected one default platform version for neptune, got {defaults!r}"
    default = defaults[0]
    version = default["ServerlessV2PlatformVersion"]
    assert default["Engine"] == "neptune", f"default entry names engine {default['Engine']!r}"
    assert default["IsDefault"] is True, f"DefaultOnly returned a non-default entry: {default!r}"
    assert default["Status"] == "enabled", f"the default version is {default['Status']!r}"
    limits = default["ServerlessV2FeaturesSupport"]
    low, high = float(limits["MinCapacity"]), float(limits["MaxCapacity"])
    assert 0 < low < high, f"the default version supports NCUs {low!r} to {high!r}"

    subnet_group = ctx.unique_name("sim2real-npt-slsplat-sng-")
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real serverless platform version",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(
        lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault",
    ))

    cluster_id = ctx.unique_name("sim2real-npt-slsplat-")
    start = {"MinCapacity": low, "MaxCapacity": low + 1.0}
    created = neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        DBSubnetGroupName=subnet_group,
        ServerlessV2ScalingConfiguration=start,
        DeletionProtection=False,
        Tags=_TAG,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, neptune, cluster_id))
    assert created["DBClusterIdentifier"] == cluster_id, created["DBClusterIdentifier"]
    assert created["ServerlessV2ScalingConfiguration"] == start, (
        f"create echoed scaling {created['ServerlessV2ScalingConfiguration']!r}, sent {start!r}"
    )

    live = _wait_cluster(ctx, neptune, cluster_id, lambda c: c["Status"] == "available", "available")
    assert live.get("ServerlessV2PlatformVersion") == version, (
        f"the new cluster runs platform version {live.get('ServerlessV2PlatformVersion')!r}, "
        f"not the default {version!r}"
    )
    assert live["ServerlessV2ScalingConfiguration"] == start, live["ServerlessV2ScalingConfiguration"]

    named = _platform_versions(neptune, Engine="neptune", ServerlessV2PlatformVersion=version)
    assert named == [default], f"looking up version {version!r} returned {named!r}, not {default!r}"
    every = _platform_versions(neptune, Engine="neptune", IncludeAll=True)
    assert default in every, f"IncludeAll omits the default version {version!r}: {every!r}"
    assert all(v["Engine"] == "neptune" for v in every), f"Engine filter leaked: {every!r}"
    assert [v for v in every if v["IsDefault"]] == [default], f"default flags: {every!r}"

    above = {"MinCapacity": low, "MaxCapacity": high + 0.5}
    code, message = _refusal(lambda: neptune.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        ServerlessV2ScalingConfiguration=above,
        ApplyImmediately=True,
    ))
    assert code == "InvalidParameterValue", f"refusal was {code!r}: {message!r}"
    prefix = "Serverless v2 capacity value "
    suffix = ". To change the cluster's scaling range, use the ModifyDBCluster call."
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"refusal message differs from its template: {message!r}"
    )
    middle = re.fullmatch(
        r"([\d.]+) is not valid\. The valid scaling range for this cluster is [\d.]+ to ([\d.]+)",
        message[len(prefix):-len(suffix)],
    )
    assert middle, f"refusal message differs from its template: {message!r}"
    sent, bound = float(middle.group(1)), float(middle.group(2))
    assert (sent, bound) == (above["MaxCapacity"], high), (
        f"refusal names value {sent!r} and bound {bound!r}, not {above['MaxCapacity']!r} and {high!r}"
    )

    unchanged = _cluster(neptune, cluster_id)
    assert unchanged["ServerlessV2ScalingConfiguration"] == start, (
        f"a refused modify changed scaling to {unchanged['ServerlessV2ScalingConfiguration']!r}"
    )

    at_limit = {"MinCapacity": low, "MaxCapacity": high}
    neptune.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        ServerlessV2ScalingConfiguration=at_limit,
        ApplyImmediately=True,
    )
    settled = _wait_cluster(
        ctx, neptune, cluster_id,
        lambda c: c["Status"] == "available"
        and c.get("ServerlessV2ScalingConfiguration") == at_limit,
        f"scaling {at_limit!r}",
    )
    assert settled.get("ServerlessV2PlatformVersion") == version, (
        f"a capacity change moved the cluster to version {settled.get('ServerlessV2PlatformVersion')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
