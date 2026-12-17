"""redshift-sql-varchar-declared-width-over-65535-rejected."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

# ---- a private single-node cluster, driven through the Redshift Data API ----

DATABASE = "probedb"
ADMIN_USER = "probeowner"
# Upper, lower and a digit, as CreateCluster requires; minted per run, never stored.
ADMIN_SECRET = "Pk" + secrets.token_hex(10) + "Q7"
# Smallest single-node types, first one the Region offers wins.
NODE_CHOICES = ("ra3.large", "ra3.xlplus", "dc2.large")
TAG = [{"Key": "purpose", "Value": "redshift-sql"}]
STATEMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(:\d+)?")
ENDED = ("FINISHED", "FAILED", "ABORTED")


def _deadline(ctx, wanted_s: float, reserve_s: float = 60.0) -> float:
    """Seconds a wait may take: what it wants, capped by the budget the runner has left."""
    left = ctx.time_left()
    if left is None:
        return wanted_s
    return max(5.0, min(wanted_s, left - reserve_s))


def _await(ctx, read, done, what: str, wanted_s: float):
    """Read until ``done`` holds, backing off from 2 s; raise naming the last read on timeout."""
    limit = _deadline(ctx, wanted_s)
    stop = time.monotonic() + limit
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached within {limit:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _retry_busy(call, busy: tuple, gone: tuple, what: str) -> None:
    """Run a delete, waiting out a holder that is still releasing it; a not-found is done."""
    pause = 2.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    raise AssertionError(f"{what} was never deleted")


def _cluster_state(rs, cluster_id):
    try:
        found = rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise
    return found[0]["ClusterStatus"] if found else None


def _drop_cluster(ctx, rs, cluster_id):
    """Delete without a final snapshot and wait until the cluster no longer describes."""
    _retry_busy(
        lambda: rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        ("InvalidClusterState",), ("ClusterNotFound",), f"cluster {cluster_id}")
    _await(ctx, lambda: _cluster_state(rs, cluster_id), lambda s: s is None,
           f"cluster {cluster_id} to be gone", 1500)


def _pick_node_type(rs) -> str:
    for node_type in NODE_CHOICES:
        offered = rs.describe_orderable_cluster_options(
            NodeType=node_type, MaxRecords=20)["OrderableClusterOptions"]
        if any(o.get("ClusterType") == "single-node" for o in offered):
            return node_type
    raise AssertionError(f"none of {NODE_CHOICES!r} is orderable as single-node here")


def _launch(ctx, label: str):
    """Security group, subnet group and cluster, each torn down in reverse; returns the cluster id."""
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    name = f"{ctx.unique_name()}-{label}".lower()
    net = ctx.network()

    group_id = ec2.create_security_group(
        GroupName=name, VpcId=net.vpc_id, Description="redshift sql probe",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": TAG + [{"Key": "Name", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=gid),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), f"security group {gid}"))
    # No ingress rule and no public address: only the Data API reaches the cluster.

    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=name, Description="redshift sql probe",
        SubnetIds=list(net.subnet_ids), Tags=TAG)
    ctx.on_cleanup(lambda sg=name: _retry_busy(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=sg),
        ("InvalidClusterSubnetGroupStateFault",), ("ClusterSubnetGroupNotFoundFault",),
        f"cluster subnet group {sg}"))

    rs.create_cluster(
        ClusterIdentifier=name, ClusterType="single-node", NodeType=_pick_node_type(rs),
        MasterUsername=ADMIN_USER, MasterUserPassword=ADMIN_SECRET, DBName=DATABASE,
        ClusterSubnetGroupName=name, VpcSecurityGroupIds=[group_id],
        PubliclyAccessible=False, AutomatedSnapshotRetentionPeriod=1, Tags=TAG)
    ctx.on_cleanup(lambda cid=name: _drop_cluster(ctx, rs, cid))

    status = _await(ctx, lambda: _cluster_state(rs, name), lambda s: s != "creating",
                    f"cluster {name} to leave 'creating'", 1500)
    assert status == "available", f"cluster {name} settled in {status!r}, expected 'available'"
    return name


def _statement(ctx, rsd, cluster_id: str, sql: str, secret_arn=None) -> dict:
    """Run one statement and return its ended DescribeStatement answer."""
    auth = {"SecretArn": secret_arn} if secret_arn else {"DbUser": ADMIN_USER}
    sid = rsd.execute_statement(ClusterIdentifier=cluster_id, Database=DATABASE, Sql=sql,
                                **auth)["Id"]
    assert STATEMENT_ID.fullmatch(sid), f"ExecuteStatement returns a UUID statement id; got {sid!r}"
    return _await(ctx, lambda: rsd.describe_statement(Id=sid), lambda d: d["Status"] in ENDED,
                  f"statement {sid} to end", 600)


def _cell(field: dict):
    return None if field.get("isNull") else next(iter(field.values()))


def _query(ctx, rsd, cluster_id: str, sql: str, secret_arn=None) -> list:
    """Rows of a statement that must succeed, as tuples; [] when it returns no result set."""
    ended = _statement(ctx, rsd, cluster_id, sql, secret_arn)
    assert ended["Status"] == "FINISHED", (
        f"statement must finish; it ended {ended['Status']!r} with {ended.get('Error')!r}")
    if not ended.get("HasResultSet"):
        return []
    rows, token = [], None
    while True:
        page = rsd.get_statement_result(Id=ended["Id"], **({"NextToken": token} if token else {}))
        rows += [tuple(_cell(f) for f in rec) for rec in page["Records"]]
        token = page.get("NextToken")
        if not token:
            return rows


def _sql_refusal(ctx, rsd, cluster_id: str, sql: str, what: str):
    """(Status, Error) of a statement the engine refuses; a statement that finishes raises."""
    ended = _statement(ctx, rsd, cluster_id, sql)
    if ended["Status"] == "FINISHED":
        raise AssertionError(f"the engine accepted {what}, which it must refuse")
    return ended["Status"], ended.get("Error")


# ---- the check ----

CHECK = "redshift-sql-varchar-declared-width-over-65535-rejected"
GROUP = "sql-data-plane"
SERVICES = ["redshift"]

WIDEST = 65535
TABLE_AT = "widest_at_limit"
TABLE_OVER = "widest_over_limit"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """VARCHAR is declared at most 65535 bytes wide: a VARCHAR(65535) column holds a value of
    that full width, and CREATE TABLE with VARCHAR(65536) is refused and creates no table.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_Character_types.html
    """
    rsd = ctx.client("redshift-data")
    cid = _launch(ctx, "rs-vcmax")

    _query(ctx, rsd, cid, f"CREATE TABLE {TABLE_AT} (v VARCHAR({WIDEST}))")
    declared = _query(ctx, rsd, cid, "SELECT character_maximum_length FROM "
                      f"information_schema.columns WHERE table_name = '{TABLE_AT}'")
    assert declared == [(WIDEST,)], (
        f"the catalog reports the declared width {WIDEST}; information_schema read {declared!r}")
    _query(ctx, rsd, cid, f"INSERT INTO {TABLE_AT} VALUES (REPEAT('w', {WIDEST}))")
    held = _query(ctx, rsd, cid, f"SELECT OCTET_LENGTH(v), COUNT(*) FROM {TABLE_AT} GROUP BY 1")
    assert held == [(WIDEST, 1)], f"one value of {WIDEST} bytes is stored whole; read {held!r}"

    got = _sql_refusal(ctx, rsd, cid, f"CREATE TABLE {TABLE_OVER} (v VARCHAR({WIDEST + 1}))",
                       f"a VARCHAR({WIDEST + 1}) column")
    assert got == ("FAILED", f"ERROR: length for type varchar cannot exceed {WIDEST}"), (
        f"a declared width one byte over {WIDEST} is refused; got {got!r}")

    tables = _query(ctx, rsd, cid, "SELECT table_name FROM information_schema.tables WHERE "
                    f"table_name IN ('{TABLE_AT}', '{TABLE_OVER}') ORDER BY 1")
    assert tables == [(TABLE_AT,)], (
        f"the refused CREATE TABLE leaves no table beside the accepted one; found {tables!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
