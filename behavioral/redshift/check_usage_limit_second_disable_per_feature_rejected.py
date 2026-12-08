"""usage-limit-second-disable-per-feature-rejected."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-limit-second-disable-per-feature-rejected"
GROUP = "usage-limit"
SERVICES = ["redshift"]

_LIMIT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ONE_DISABLE = ("InvalidParameterValue", "Only one DISABLE usage limit allowed per feature")
_TAG = [{"Key": "sim2real", "Value": "usage-limit-disable"}]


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
    cluster_id = ctx.unique_name("sim2real-rs-uldis-")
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A feature holds one usage limit whose BreachAction is disable: a second is refused on create
    and on modify, other actions and other features are not, and freeing the slot admits the call.
    """
    rs = ctx.client("redshift")
    cluster_id = _own_cluster(ctx, rs)

    def create(feature, limit_type, amount, period, action):
        made = rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType=feature, LimitType=limit_type,
            Amount=amount, Period=period, BreachAction=action, Tags=_TAG,
        )
        assert _LIMIT_ID.match(made["UsageLimitId"]), (
            f"UsageLimitId {made['UsageLimitId']!r} is not a UUID"
        )
        ctx.on_cleanup(_drop_limit(rs, made["UsageLimitId"]))
        return made["UsageLimitId"]

    daily_disable = create("spectrum", "data-scanned", 5, "daily", "disable")

    def second_disable():
        return rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType="spectrum", LimitType="data-scanned",
            Amount=6, Period="weekly", BreachAction="disable", Tags=_TAG,
        )

    got = _refusal(second_disable)
    assert got == _ONE_DISABLE, f"a second disable limit on spectrum gave {got!r}, expected {_ONE_DISABLE!r}"

    weekly_log = create("spectrum", "data-scanned", 6, "weekly", "log")
    other_feature_disable = create("concurrency-scaling", "time", 30, "daily", "disable")

    got = _refusal(lambda: rs.modify_usage_limit(UsageLimitId=weekly_log, BreachAction="disable"))
    assert got == _ONE_DISABLE, f"modifying a second spectrum limit to disable gave {got!r}"

    held = _limits(rs, cluster_id)
    view = {k: (v["FeatureType"], v["Period"], v["BreachAction"]) for k, v in held.items()}
    expected = {
        daily_disable: ("spectrum", "daily", "disable"),
        weekly_log: ("spectrum", "weekly", "log"),
        other_feature_disable: ("concurrency-scaling", "daily", "disable"),
    }
    assert view == expected, (
        f"the cluster's limits after the refusals are {sorted(view.values())!r}, "
        f"expected {sorted(expected.values())!r}"
    )

    rs.delete_usage_limit(UsageLimitId=daily_disable)
    _await(ctx, lambda: daily_disable in _limits(rs, cluster_id),
           lambda still_listed: not still_listed, "the deleted disable limit leaving the listing",
           budget_s=120.0)

    readmitted = second_disable()
    ctx.on_cleanup(_drop_limit(rs, readmitted["UsageLimitId"]))
    assert _LIMIT_ID.match(readmitted["UsageLimitId"]), (
        f"UsageLimitId {readmitted['UsageLimitId']!r} is not a UUID"
    )
    final = _limits(rs, cluster_id)
    spectrum_disables = sorted(
        (v["Period"], v["Amount"]) for v in final.values()
        if v["FeatureType"] == "spectrum" and v["BreachAction"] == "disable"
    )
    assert spectrum_disables == [("weekly", 6)], (
        f"with the slot freed, spectrum's disable limits are {spectrum_disables!r}, expected the weekly one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
