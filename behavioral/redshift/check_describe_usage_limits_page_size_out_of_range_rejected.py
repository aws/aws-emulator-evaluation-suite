"""describe-usage-limits-page-size-out-of-range-rejected."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-usage-limits-page-size-out-of-range-rejected"
GROUP = "usage-limit"
SERVICES = ["redshift"]

_TAG = [{"Key": "sim2real", "Value": "describe-usage-limits-page-size-out-of-range-rejected"}]

_LIMIT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _cluster_state(rs, cluster_id):
    """The cluster's status, or None once Redshift no longer knows it."""
    try:
        found = rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise
    return found[0]["ClusterStatus"]


def _await(ctx, read, done, what, budget_s=1500.0):
    """Poll ``read`` with backoff from 2 s until ``done`` holds; raise naming the last value."""
    left = ctx.time_left()
    budget = min(budget_s, left - 120) if left is not None else budget_s
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _remove_cluster(ctx, rs, cluster_id):
    """Delete the cluster (retrying while it is still settling) and wait until it is gone."""
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 30))
    _await(ctx, lambda: _cluster_state(rs, cluster_id), lambda s: s is None,
           f"deletion of cluster {cluster_id}", budget_s=900.0)


def _drop_limit(rs, limit_id):
    """Teardown for one usage limit: gone already is fine, any other failure raises."""
    def undo():
        try:
            rs.delete_usage_limit(UsageLimitId=limit_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UsageLimitNotFound":
                raise
    return undo


def _own_cluster(ctx, rs):
    """Create a single-node cluster that only this check uses, and wait until it is available."""
    cluster_id = ctx.unique_name("sim2real-rs-ulpage-")
    db_user = "awsuser"
    db_password = "Rs1" + uuid.uuid4().hex[:24]
    rs.create_cluster(
        ClusterIdentifier=cluster_id, NodeType="ra3.large", ClusterType="single-node",
        DBName="dev", PubliclyAccessible=False, Encrypted=True,
        AutomatedSnapshotRetentionPeriod=1, Tags=_TAG,
        **{"MasterUsername": db_user, "MasterUserPassword": db_password},
    )
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rs, cluster_id))
    _await(ctx, lambda: _cluster_state(rs, cluster_id),
           lambda s: s in ("available", "incompatible-network", "insufficient-capacity"),
           f"cluster {cluster_id} reaching a settled state")
    state = _cluster_state(rs, cluster_id)
    assert state == "available", f"cluster settled as {state!r}, expected 'available'"
    return cluster_id


_PAGE_SIZE = ("InvalidParameterValue", "Invalid value for max records. Must be between 20 and 100")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeUsageLimits takes a page size from 20 to 100: 19 and 101 are refused, while 20 and
    100 both return the cluster's limits, each once, with no marker when they fit one page.
    """
    rs = ctx.client("redshift")
    cluster_id = _own_cluster(ctx, rs)

    own = set()
    for feature, limit_type, period in (
        ("spectrum", "data-scanned", "daily"),
        ("spectrum", "data-scanned", "weekly"),
        ("concurrency-scaling", "time", "monthly"),
    ):
        made = rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType=feature, LimitType=limit_type,
            Amount=3, Period=period, BreachAction="log", Tags=_TAG,
        )
        assert _LIMIT_ID.match(made["UsageLimitId"]), f"UsageLimitId {made['UsageLimitId']!r} is not a UUID"
        ctx.on_cleanup(_drop_limit(rs, made["UsageLimitId"]))
        own.add(made["UsageLimitId"])

    for size in (19, 101):
        got = _refusal(lambda s=size: rs.describe_usage_limits(ClusterIdentifier=cluster_id, MaxRecords=s))
        assert got == _PAGE_SIZE, f"MaxRecords={size} gave {got!r}, expected {_PAGE_SIZE!r}"

    for size in (20, 100):
        page = rs.describe_usage_limits(ClusterIdentifier=cluster_id, MaxRecords=size)
        ids = [u["UsageLimitId"] for u in page["UsageLimits"]]
        assert sorted(ids) == sorted(own), (
            f"MaxRecords={size} returned {len(ids)} limit(s), expected the {len(own)} this cluster holds"
        )
        assert not page.get("Marker"), f"MaxRecords={size} returned a marker for a single page of {len(ids)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
