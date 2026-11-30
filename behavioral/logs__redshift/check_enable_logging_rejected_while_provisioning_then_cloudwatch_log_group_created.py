"""enable-logging-rejected-while-provisioning-then-cloudwatch-log-group-created."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-logging-rejected-while-provisioning-then-cloudwatch-log-group-created"
GROUP = "audit-logging"
SERVICES = ["logs", "redshift"]

_ADMIN_USERNAME = "sim2realadmin"
_DB_NAME = "sim2real"
_NOT_FOUND_CLUSTER = ("ClusterNotFound", "ClusterNotFoundFault")
_NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus")


def _code_and_message(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _node_type(rs) -> str:
    """The cheapest single-node orderable node type this region offers."""
    available: list[str] = []
    marker = None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = rs.describe_orderable_cluster_options(**kwargs)
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != "single-node":
                continue
            nt = opt.get("NodeType")
            if nt and nt not in available:
                available.append(nt)
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((nt for nt in _NODE_TYPE_PREFERENCE if nt in available), None)
    if chosen is None:
        assert available, "no orderable single-node options in this region"
        chosen = sorted(available)[0]
    return chosen


def _delete_until_gone(delete, busy_code, gone_codes, timeout_s):
    """Teardown delete: done on a gone code; busy_code is retried to the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name).get("logGroups", [])
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group {name!r} still present after {budget_s}s of deletes"
                )
            time.sleep(interval_s)


def _cluster_status(rs, cluster_id):
    try:
        clusters = rs.describe_clusters(ClusterIdentifier=cluster_id).get("Clusters", [])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in _NOT_FOUND_CLUSTER:
            return None
        raise
    return clusters[0]["ClusterStatus"] if clusters else None


def _delete_cluster_and_wait(rs, cluster_id, timeout_s=1200.0, interval_s=15.0):
    """Delete the cluster, re-sending while it is in a state that refuses a delete, and wait
    until DescribeClusters no longer finds it; a timeout raises."""
    deadline = time.monotonic() + timeout_s
    status = _cluster_status(rs, cluster_id)
    while status is not None:
        if status != "deleting":
            try:
                rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code in _NOT_FOUND_CLUSTER:
                    return
                if code != "InvalidClusterState":
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"cluster {cluster_id!r} still present after {timeout_s}s, status={status!r}")
        time.sleep(interval_s)
        status = _cluster_status(rs, cluster_id)


def _wait_for_available(rs, cluster_id, timeout_s=1200.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = _cluster_status(rs, cluster_id)
        if status == "available":
            return
        time.sleep(interval_s)
    raise AssertionError(f"cluster {cluster_id!r} never reached available, last status={status!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """EnableLogging to CloudWatch is refused with InvalidClusterState while a cluster is still
    provisioning, with logging left disabled; once the cluster is available the identical call
    succeeds and Redshift itself creates the CloudWatch Logs log group for the exported log type.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/db-auditing.html
    """
    rs = ctx.client("redshift")
    logs = ctx.client("logs")

    subnet_group = ctx.unique_name("sim2real-behav-rs-log-net-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group,
        Description="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=subnet_group),
        "InvalidClusterSubnetGroupStateFault", ("ClusterSubnetGroupNotFoundFault",), 120,
    ))

    cluster_id = ctx.unique_name("sim2real-behav-rs-log-").lower()
    log_group = f"/aws/redshift/cluster/{cluster_id}/connectionlog"
    # Registered before the cluster's delete so it runs once the cluster, the log writer, is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))

    password = "Aa1!" + secrets.token_urlsafe(18)
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=_node_type(rs),
        MasterUsername=_ADMIN_USERNAME,
        MasterUserPassword=password,
        DBName=_DB_NAME,
        PubliclyAccessible=False,
        ClusterSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(rs, cluster_id))

    def _enable():
        return rs.enable_logging(
            ClusterIdentifier=cluster_id,
            LogDestinationType="cloudwatch",
            LogExports=["connectionlog"],
        )

    code, message = _code_and_message(_enable)
    assert code == "InvalidClusterState", (
        f"expected InvalidClusterState while provisioning, got {code}: {message!r}"
    )
    assert message == "Logging cannot be enabled at this time. Please try again later.", (
        f"unexpected message {message!r}"
    )

    status = rs.describe_logging_status(ClusterIdentifier=cluster_id)
    assert status["LoggingEnabled"] is False, (
        f"a refused EnableLogging must leave logging disabled, got {status['LoggingEnabled']!r}"
    )

    _wait_for_available(rs, cluster_id)

    enabled = _enable()
    assert enabled["LoggingEnabled"] is True, (
        f"expected LoggingEnabled True, got {enabled['LoggingEnabled']!r}"
    )
    assert enabled["LogDestinationType"] == "cloudwatch", (
        f"expected LogDestinationType cloudwatch, got {enabled['LogDestinationType']!r}"
    )
    assert enabled["LogExports"] == ["connectionlog"], (
        f"expected LogExports [connectionlog], got {enabled['LogExports']!r}"
    )

    deadline = time.monotonic() + 300.0
    group_names: list[str] = []
    while True:
        group_names = [
            g["logGroupName"]
            for g in logs.describe_log_groups(logGroupNamePrefix=log_group).get("logGroups", [])
        ]
        if log_group in group_names or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert log_group in group_names, (
        f"expected CloudWatch Logs group {log_group!r} to exist, saw {group_names!r}"
    )

    status = rs.describe_logging_status(ClusterIdentifier=cluster_id)
    assert status["LoggingEnabled"] is True, (
        f"expected DescribeLoggingStatus LoggingEnabled True, got {status['LoggingEnabled']!r}"
    )
    assert status["LogDestinationType"] == "cloudwatch", (
        f"expected DescribeLoggingStatus LogDestinationType cloudwatch, got {status['LogDestinationType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
