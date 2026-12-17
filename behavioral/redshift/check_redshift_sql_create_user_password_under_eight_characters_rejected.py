"""redshift-sql-create-user-password-under-eight-characters-rejected."""

from __future__ import annotations

import json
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

CHECK = "redshift-sql-create-user-password-under-eight-characters-rejected"
GROUP = "sql-data-plane"
SERVICES = ["redshift"]

LOGIN = "probe_login"


def _drop_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A clear-text CREATE USER password must be at least 8 characters: one of 7 is refused and
    no user exists, while its 8-character neighbour creates a user that signs in with it.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_USER.html
    """
    rsd = ctx.client("redshift-data")
    sm = ctx.client("secretsmanager")
    cid = _launch(ctx, "rs-pwlen")

    # Upper, lower and a digit in both, so the length is the only rule the short one breaks.
    seven = "Rb4" + secrets.token_hex(2)
    eight = seven + "8"
    assert (len(seven), len(eight)) == (7, 8), f"lengths built wrong: {len(seven)}, {len(eight)}"

    got = _sql_refusal(ctx, rsd, cid, f"CREATE USER {LOGIN} PASSWORD '{seven}'",
                       "a 7-character password")
    assert got == ("FAILED", "ERROR: password must contain at least 8 characters"), (
        f"a 7-character password is refused for its length; got {got!r}")
    users = _query(ctx, rsd, cid, f"SELECT usename FROM pg_user WHERE usename = '{LOGIN}'")
    assert users == [], f"the refused CREATE USER must leave no user; pg_user read {users!r}"

    _query(ctx, rsd, cid, f"CREATE USER {LOGIN} PASSWORD '{eight}'")
    users = _query(ctx, rsd, cid, f"SELECT usename FROM pg_user WHERE usename = '{LOGIN}'")
    assert users == [(LOGIN,)], f"the 8-character password creates the user; pg_user read {users!r}"

    # Signing in with the new password: the Data API logs on with the secret's credentials.
    arn = sm.create_secret(Name=f"{ctx.unique_name()}-rs-login", Tags=TAG,
                           SecretString=json.dumps({"username": LOGIN, "password": eight}))["ARN"]
    ctx.on_cleanup(lambda a=arn: _drop_secret(sm, a))
    who = _query(ctx, rsd, cid, "SELECT current_user", secret_arn=arn)
    assert who == [(LOGIN,)], f"a session signed in with the new password runs as {LOGIN!r}; got {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
