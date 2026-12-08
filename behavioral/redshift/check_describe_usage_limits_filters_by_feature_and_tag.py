"""describe-usage-limits-filters-by-feature-and-tag."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-usage-limits-filters-by-feature-and-tag"
GROUP = "usage-limit"
SERVICES = ["redshift"]

_TAG = [{"Key": "sim2real", "Value": "describe-usage-limits-filters-by-feature-and-tag"}]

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
    cluster_id = ctx.unique_name("sim2real-rs-ulflt-")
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


def _filtered(rs, **kw):
    """Ids DescribeUsageLimits returns for the filter, across every page."""
    ids, marker = set(), None
    while True:
        args = dict(kw, MaxRecords=100)
        if marker:
            args["Marker"] = marker
        page = rs.describe_usage_limits(**args)
        ids.update(u["UsageLimitId"] for u in page["UsageLimits"])
        marker = page.get("Marker")
        if not marker:
            return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUsageLimits narrows by FeatureType and by tag: a list of tag keys or of tag values
    matches limits carrying any of them, and each filter returns exactly the matching limits.
    """
    rs = ctx.client("redshift")
    cluster_id = _own_cluster(ctx, rs)
    key_a = ctx.unique_name("sim2real-ka-")
    key_b = ctx.unique_name("sim2real-kb-")
    value_x = ctx.unique_name("sim2real-vx-")
    value_y = ctx.unique_name("sim2real-vy-")

    def create(feature, limit_type, period, extra_tags):
        made = rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType=feature, LimitType=limit_type,
            Amount=4, Period=period, BreachAction="log", Tags=_TAG + extra_tags,
        )
        assert _LIMIT_ID.match(made["UsageLimitId"]), f"UsageLimitId {made['UsageLimitId']!r} is not a UUID"
        ctx.on_cleanup(_drop_limit(rs, made["UsageLimitId"]))
        return made["UsageLimitId"]

    spectrum_a = create("spectrum", "data-scanned", "daily", [{"Key": key_a, "Value": value_x}])
    spectrum_b = create("spectrum", "data-scanned", "weekly", [{"Key": key_b, "Value": value_y}])
    scaling_a = create("concurrency-scaling", "time", "monthly", [{"Key": key_a, "Value": value_y}])

    cases = {
        "FeatureType=spectrum": ({"ClusterIdentifier": cluster_id, "FeatureType": "spectrum"},
                                 {spectrum_a, spectrum_b}),
        "FeatureType=concurrency-scaling": (
            {"ClusterIdentifier": cluster_id, "FeatureType": "concurrency-scaling"}, {scaling_a}),
        "TagKeys=[a]": ({"TagKeys": [key_a]}, {spectrum_a, scaling_a}),
        "TagKeys=[a,b]": ({"TagKeys": [key_a, key_b]}, {spectrum_a, spectrum_b, scaling_a}),
        "TagValues=[y]": ({"TagValues": [value_y]}, {spectrum_b, scaling_a}),
        "TagValues=[x]": ({"TagValues": [value_x]}, {spectrum_a}),
    }
    names = {spectrum_a: "spectrum-a", spectrum_b: "spectrum-b", scaling_a: "scaling-a"}

    def labels(filters):
        return sorted(names.get(i, "not-created-here") for i in _filtered(rs, **filters))

    for label, (filters, expected) in cases.items():
        want = sorted(names[i] for i in expected)
        got = _await(ctx, lambda f=filters: labels(f), lambda seen, w=want: seen == w,
                     f"DescribeUsageLimits {label} returning exactly {want}", budget_s=120.0)
        assert got == want, f"{label} returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
