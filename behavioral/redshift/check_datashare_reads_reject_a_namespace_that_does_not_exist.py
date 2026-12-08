"""datashare-reads-reject-a-namespace-that-does-not-exist."""

from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "datashare-reads-reject-a-namespace-that-does-not-exist"
GROUP = "datasharing"
SERVICES = ["redshift"]

_GONE = "ClusterNotFound"
_REFUSED = (
    "InvalidNamespaceFault",
    "The namespace isn't valid because the namespace doesn't exist. Provide a valid namespace.",
)


def _wait_s(ctx, floor_s: float, keep_s: float) -> float:
    """Seconds this wait may take: the runner's remaining time less ``keep_s``, at least ``floor_s``."""
    left = ctx.time_left()
    return 1800.0 if left is None else max(floor_s, left - keep_s)


def _until(probe, ready, limit_s: float, label: str):
    """Repeat ``probe`` with a growing pause until ``ready`` holds on its value, or fail at ``limit_s``."""
    stop = time.monotonic() + limit_s
    nap = 2.0
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen within {limit_s:.0f}s; last={seen!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)


def _described(rs, ident):
    """The cluster record, or None once DescribeClusters no longer knows the identifier."""
    try:
        return rs.describe_clusters(ClusterIdentifier=ident)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _remove(rs, ident) -> None:
    """Delete the cluster with no final snapshot, retrying a bounded number of times while it settles."""
    for turn in range(6):
        try:
            rs.delete_cluster(ClusterIdentifier=ident, SkipFinalClusterSnapshot=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _GONE:
                return
            if code != "InvalidClusterState" or turn == 5:
                raise
        time.sleep(5 * (turn + 1))


def _outcome(call):
    """('ok', shares) when ``call`` succeeds, (code, message) when the API refuses it."""
    try:
        return "ok", call()["DataShares"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a cluster exists, DescribeDataSharesForProducer and ForConsumer scoped to its namespace
    ARN answer an empty list; once the cluster is deleted, the same two reads of that ARN are
    refused with InvalidNamespaceFault.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeDataSharesForProducer.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeDataSharesForConsumer.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DeleteCluster.html
    """
    rs = ctx.client("redshift")
    ident = ctx.unique_name("sim2real-nsgone-")

    rs.create_cluster(
        ClusterIdentifier=ident,
        NodeType="ra3.large",
        ClusterType="single-node",
        MasterUsername="shareadmin",
        MasterUserPassword="Qz" + uuid.uuid4().hex[:20] + "7W",
        DBName="sharedb",
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda i=ident: _remove(rs, i))

    live = _until(
        lambda: _described(rs, ident),
        lambda c: c is not None and c["ClusterStatus"] == "available",
        _wait_s(ctx, 600, keep_s=600),
        "the cluster reaching available",
    )
    namespace = live["ClusterNamespaceArn"]

    def producer():
        return _outcome(lambda: rs.describe_data_shares_for_producer(ProducerArn=namespace))

    def consumer():
        return _outcome(lambda: rs.describe_data_shares_for_consumer(ConsumerArn=namespace))

    before = (producer(), consumer())
    assert before == (("ok", []), ("ok", [])), (
        f"the live cluster's namespace answered producer and consumer reads with {before!r}, "
        "expected two empty lists"
    )

    _remove(rs, ident)
    _until(
        lambda: _described(rs, ident),
        lambda c: c is None,
        _wait_s(ctx, 300, keep_s=240),
        "DescribeClusters refusing the deleted cluster",
    )

    as_producer = _until(
        producer, lambda r: r[0] != "ok", _wait_s(ctx, 120, keep_s=30),
        "the producer read of the deleted cluster's namespace being refused",
    )
    assert as_producer == _REFUSED, (
        f"DescribeDataSharesForProducer of the deleted cluster's namespace answered {as_producer!r}"
    )
    as_consumer = consumer()
    assert as_consumer == _REFUSED, (
        f"DescribeDataSharesForConsumer of the deleted cluster's namespace answered {as_consumer!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
