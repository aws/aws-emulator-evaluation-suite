"""cluster-namespace-answers-datashare-and-endpoint-grant-reads-until-deleted."""

from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-namespace-answers-datashare-and-endpoint-grant-reads-until-deleted"
GROUP = "datasharing"
SERVICES = ["redshift"]

ADMIN_USER = "nsowner"
DATABASE = "nsdb"
NODE_TYPE = "ra3.large"
_CLUSTER_GONE = ("ClusterNotFound",)
_STATEMENT_DONE = ("FINISHED", "FAILED", "ABORTED")


def _seconds(ctx, floor_s: float, reserve_s: float) -> float:
    """A wait bound inside what the runner still allows this check, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return 1800.0
    return max(floor_s, left - reserve_s)


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s to 20 s; raise once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _cluster_or_none(rs, cluster_id):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _CLUSTER_GONE:
            return None
        raise


def _drop_cluster(rs, cluster_id) -> None:
    """Delete the cluster without a final snapshot; a cluster still settling is retried briefly."""
    for attempt in range(8):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _CLUSTER_GONE:
                return
            if code != "InvalidClusterState" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _shares(rs, operation: str, **scope) -> list:
    pages = rs.get_paginator(operation).paginate(**scope)
    return [s for page in pages for s in page["DataShares"]]


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A new cluster's namespace, the one SQL current_namespace names, answers the scoped datashare
    producer and consumer reads with an empty list where a namespace ARN naming no namespace is
    refused, the cluster lists no endpoint grants, and after its delete that read is refused.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeDataSharesForProducer.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeEndpointAuthorization.html
    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_CURRENT_NAMESPACE.html
    """
    rs = ctx.client("redshift")
    rsd = ctx.client("redshift-data")
    account = ctx.client("sts").get_caller_identity()["Account"]

    cluster_id = ctx.unique_name("sim2real-nsr-")
    password = "Nk" + uuid.uuid4().hex[:18] + "4R"

    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        NodeType=NODE_TYPE,
        ClusterType="single-node",
        MasterUsername=ADMIN_USER,
        MasterUserPassword=password,
        DBName=DATABASE,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(rs, cid))

    cluster = _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is not None and c["ClusterStatus"] == "available",
        _seconds(ctx, 600, reserve_s=700),
        f"cluster {cluster_id} to become available",
    )
    namespace_arn = cluster["ClusterNamespaceArn"]
    ns_prefix = f"arn:aws:redshift:{ctx.region}:{account}:namespace:"
    assert namespace_arn.startswith(ns_prefix), (
        f"ClusterNamespaceArn has shape {namespace_arn.split(':')[:5]!r}, expected {ns_prefix!r}+guid"
    )
    namespace_id = namespace_arn[len(ns_prefix):]

    sid = rsd.execute_statement(
        ClusterIdentifier=cluster_id, Database=DATABASE, DbUser=ADMIN_USER,
        Sql="SELECT current_namespace",
    )["Id"]
    done = _poll(
        lambda: rsd.describe_statement(Id=sid),
        lambda d: d["Status"] in _STATEMENT_DONE,
        _seconds(ctx, 120, reserve_s=600),
        "SELECT current_namespace to finish",
    )
    assert done["Status"] == "FINISHED", (
        f"SELECT current_namespace ended {done['Status']!r} with error {done.get('Error')!r}"
    )
    rows = rsd.get_statement_result(Id=sid)["Records"]
    assert rows == [[{"stringValue": namespace_id}]], (
        f"SQL current_namespace returned {rows!r}, not the guid that ends ClusterNamespaceArn"
    )

    produced = _shares(rs, "describe_data_shares_for_producer", ProducerArn=namespace_arn)
    assert produced == [], f"a new namespace produces {len(produced)} datashare(s), expected 0"
    consumed = _shares(rs, "describe_data_shares_for_consumer", ConsumerArn=namespace_arn)
    assert consumed == [], f"a new namespace consumes {len(consumed)} datashare(s), expected 0"
    own = [s for s in _shares(rs, "describe_data_shares") if s.get("ProducerArn") == namespace_arn]
    assert own == [], f"DescribeDataShares lists {len(own)} share(s) produced by the new namespace"

    no_such = f"{ns_prefix}{uuid.uuid4()}"
    missing = (
        "InvalidNamespaceFault",
        "The namespace isn't valid because the namespace doesn't exist. Provide a valid namespace.",
    )
    as_producer = _refusal(lambda: rs.describe_data_shares_for_producer(ProducerArn=no_such))
    assert as_producer == missing, (
        f"DescribeDataSharesForProducer for a namespace that was never created answered {as_producer!r}"
    )
    as_consumer = _refusal(lambda: rs.describe_data_shares_for_consumer(ConsumerArn=no_such))
    assert as_consumer == missing, (
        f"DescribeDataSharesForConsumer for a namespace that was never created answered {as_consumer!r}"
    )

    grants = rs.describe_endpoint_authorization(ClusterIdentifier=cluster_id)
    assert grants["EndpointAuthorizationList"] == [], (
        f"a new cluster lists {len(grants['EndpointAuthorizationList'])} endpoint grant(s), expected 0"
    )

    _drop_cluster(rs, cluster_id)
    _poll(
        lambda: _cluster_or_none(rs, cluster_id),
        lambda c: c is None,
        _seconds(ctx, 300, reserve_s=30),
        f"cluster {cluster_id} to be deleted",
    )
    after = _refusal(lambda: rs.describe_endpoint_authorization(ClusterIdentifier=cluster_id))
    assert after == ("ClusterNotFound", "The specified cluster identifier can't be found."), (
        f"DescribeEndpointAuthorization on the deleted cluster answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
