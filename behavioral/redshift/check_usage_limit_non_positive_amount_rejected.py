"""usage-limit-non-positive-amount-rejected."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-limit-non-positive-amount-rejected"
GROUP = "usage-limit"
SERVICES = ["redshift"]

_TAG = [{"Key": "sim2real", "Value": "usage-limit-non-positive-amount-rejected"}]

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
    cluster_id = ctx.unique_name("sim2real-rs-ulamt-")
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

_NON_POSITIVE = ("InvalidUsageLimit", "Usage limit amount can not be a non-positive value.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A usage limit's Amount must be positive: zero and negative amounts are refused on create and
    on modify, while 1 is accepted and a refused modify leaves the stored amount unchanged.
    """
    rs = ctx.client("redshift")
    cluster_id = _own_cluster(ctx, rs)

    def create(amount):
        return rs.create_usage_limit(
            ClusterIdentifier=cluster_id, FeatureType="concurrency-scaling", LimitType="time",
            Amount=amount, Period="weekly", BreachAction="emit-metric", Tags=_TAG,
        )

    for amount in (0, -1):
        got = _refusal(lambda a=amount: create(a))
        assert got == _NON_POSITIVE, f"Amount={amount} on create gave {got!r}, expected {_NON_POSITIVE!r}"
    assert _limits(rs, cluster_id) == {}, (
        f"refused creates left {len(_limits(rs, cluster_id))} limit(s) behind"
    )

    made = create(1)
    limit_id = made["UsageLimitId"]
    assert _LIMIT_ID.match(limit_id), f"UsageLimitId {limit_id!r} is not a UUID"
    ctx.on_cleanup(_drop_limit(rs, limit_id))
    assert made["Amount"] == 1, f"create with Amount=1 answered Amount {made['Amount']!r}"

    for amount in (0, -5):
        got = _refusal(lambda a=amount: rs.modify_usage_limit(UsageLimitId=limit_id, Amount=a))
        assert got == _NON_POSITIVE, f"Amount={amount} on modify gave {got!r}, expected {_NON_POSITIVE!r}"

    after = rs.describe_usage_limits(UsageLimitId=limit_id)["UsageLimits"]
    assert [(u["UsageLimitId"] == limit_id, u["Amount"]) for u in after] == [(True, 1)], (
        f"after refused modifies the lookup returned amounts {[u['Amount'] for u in after]!r}, expected [1]"
    )

    raised = rs.modify_usage_limit(UsageLimitId=limit_id, Amount=2)
    assert raised["Amount"] == 2, f"modify to Amount=2 answered {raised['Amount']!r}"
    reread = _limits(rs, cluster_id)
    assert {k: v["Amount"] for k, v in reread.items()} == {limit_id: 2}, (
        f"the cluster holds {len(reread)} limit(s) with amounts {sorted(v['Amount'] for v in reread.values())!r}, expected one at 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
