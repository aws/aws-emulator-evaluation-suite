"""usage-limit-feature-rejects-mismatched-limit-type."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-limit-feature-rejects-mismatched-limit-type"
GROUP = "usage-limit"
SERVICES = ["redshift"]

_TAG = [{"Key": "sim2real", "Value": "usage-limit-feature-rejects-mismatched-limit-type"}]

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
    cluster_id = ctx.unique_name("sim2real-rs-ulmix-")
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


def _limits(rs, cluster_id):
    """Every usage limit on the cluster, across all pages, keyed by id."""
    out, marker = {}, None
    while True:
        kw = {"ClusterIdentifier": cluster_id, "MaxRecords": 100}
        if marker:
            kw["Marker"] = marker
        page = rs.describe_usage_limits(**kw)
        for item in page["UsageLimits"]:
            out[item["UsageLimitId"]] = item
        marker = page.get("Marker")
        if not marker:
            return out

def _mismatch(feature_upper, allowed):
    return ("InvalidParameterValue", f"{feature_upper} feature supports only following LimitTypes: [{allowed}]")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Each usage-limit feature accepts only its own LimitType: spectrum counts data scanned and
    concurrency scaling counts time, the crossed pair is refused and no limit is stored for it.
    """
    rs = ctx.client("redshift")
    cluster_id = _own_cluster(ctx, rs)

    def create(feature, limit_type, amount):
        return rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType=feature, LimitType=limit_type,
            Amount=amount, Period="monthly", BreachAction="log", Tags=_TAG,
        )

    crossed = {
        ("spectrum", "time"): _mismatch("SPECTRUM", "DATA_SCANNED"),
        ("concurrency-scaling", "data-scanned"): _mismatch("CONCURRENCY_SCALING", "TIME"),
    }
    for (feature, limit_type), expected in crossed.items():
        got = _refusal(lambda f=feature, t=limit_type: create(f, t, 11))
        assert got == expected, f"{feature} with LimitType {limit_type} gave {got!r}, expected {expected!r}"

    assert _limits(rs, cluster_id) == {}, (
        f"refused creates left {len(_limits(rs, cluster_id))} limit(s) behind"
    )

    stored = {}
    for feature, limit_type, amount in (("spectrum", "data-scanned", 2), ("concurrency-scaling", "time", 45)):
        made = create(feature, limit_type, amount)
        assert _LIMIT_ID.match(made["UsageLimitId"]), f"UsageLimitId {made['UsageLimitId']!r} is not a UUID"
        ctx.on_cleanup(_drop_limit(rs, made["UsageLimitId"]))
        stored[made["UsageLimitId"]] = (feature, limit_type, amount)

    held = {k: (v["FeatureType"], v["LimitType"], v["Amount"]) for k, v in _limits(rs, cluster_id).items()}
    assert held == stored, f"the cluster holds {sorted(held.values())!r}, expected {sorted(stored.values())!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
