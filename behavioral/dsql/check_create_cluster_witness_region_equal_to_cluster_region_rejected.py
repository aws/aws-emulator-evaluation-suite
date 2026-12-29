"""create-cluster-witness-region-equal-to-cluster-region-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-cluster-witness-region-equal-to-cluster-region-rejected'
GROUP = 'multi-region-validation'
SERVICES = ['dsql']


def _drop_cluster(dsql, cid: str) -> None:
    try:
        dsql.update_cluster(identifier=cid, deletionProtectionEnabled=False)
        dsql.delete_cluster(identifier=cid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(ctx, dsql, **request) -> ClientError:
    """The ClientError a CreateCluster must raise; an accepted cluster is deleted, then reported."""
    try:
        made = dsql.create_cluster(**request)
    except ClientError as exc:
        return exc
    ctx.on_cleanup(lambda cid=made["identifier"]: _drop_cluster(dsql, cid))
    raise AssertionError(f"CreateCluster was accepted, status {made.get('status')!r}; expected a refusal")


def _cluster_ids(dsql) -> set[str]:
    """Identifiers of every cluster ListClusters returns, across all pages."""
    ids = set()
    for page in dsql.get_paginator("list_clusters").paginate():
        ids.update(summary["identifier"] for summary in page["clusters"])
    return ids


def _carries_marker(dsql, cid: str, marker: str) -> bool:
    """Whether the cluster's Name tag is this run's marker; a cluster gone meanwhile carries none."""
    try:
        arn = dsql.get_cluster(identifier=cid)["arn"]
        found = dsql.list_tags_for_resource(resourceArn=arn)["tags"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return found.get("Name") == marker


def _await_active(ctx, dsql, cid: str) -> dict:
    """Poll GetCluster until the cluster leaves CREATING, within the check's budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 120.0))
    while True:
        seen = dsql.get_cluster(identifier=cid)
        if seen["status"] in ("ACTIVE", "FAILED"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"control cluster still {seen['status']!r} when the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a witness Region equal to the cluster's own Region with a
    ValidationException and creates no cluster, while the same request without it succeeds."""
    dsql = ctx.client("dsql")

    control = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"sim2real": CHECK, "Name": ctx.unique_name("sim2real-dsql-single-")},
    )
    cid = control["identifier"]
    ctx.on_cleanup(lambda cid=cid: _drop_cluster(dsql, cid))
    assert isinstance(cid, str) and re.fullmatch(r"[a-z0-9]{26}", cid), (
        "CreateCluster returned an identifier that is not 26 lowercase letters or digits")
    seen = _await_active(ctx, dsql, cid)
    assert seen["status"] == "ACTIVE", f"single-Region cluster ended {seen['status']!r}"
    assert "witnessRegion" not in (seen.get("multiRegionProperties") or {}), (
        f"a cluster created without a witness Region reports one: {seen['multiRegionProperties']!r}")

    marker = ctx.unique_name("sim2real-dsql-witness-")
    before = _cluster_ids(dsql)
    exc = _refused(
        ctx, dsql,
        deletionProtectionEnabled=False,
        multiRegionProperties={"witnessRegion": ctx.region},
        tags={"sim2real": CHECK, "Name": marker},
    )
    err = exc.response["Error"]
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    got = (status, err["Code"], err["Message"])
    region = ctx.region
    expected = (
        f"Invalid input 'multi-region-properties.witness-region: {region}'. Aurora DSQL can't create "
        f"the multi-region cluster because the witness Region '{region}' must be different from the "
        "cluster Region. Choose a different AWS Region and try again."
    )
    assert got == (400, "ValidationException", expected), (
        f"a witness Region equal to the cluster Region drew {got!r}")

    appeared = _cluster_ids(dsql) - before
    leaked = sorted(c for c in appeared if _carries_marker(dsql, c, marker))
    assert leaked == [], f"{len(leaked)} cluster(s) carrying the refused request's tags exist"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
