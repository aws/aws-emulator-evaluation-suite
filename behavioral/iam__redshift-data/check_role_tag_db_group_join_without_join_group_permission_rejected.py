"""role-tag-db-group-join-without-join-group-permission-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-tag-db-group-join-without-join-group-permission-rejected"
GROUP = "permissions"
SERVICES = ["iam", "redshift-data"]

_DB = "dev"
_ADMIN = "groupadmin"
_READER = "tagreader"
_GROUP_TAG = "RedshiftDbGroups"
_CLUSTER_READY_WAIT_S = 1500.0
_CLUSTER_DELETE_WAIT_S = 840.0
_SQL_WAIT_S = 300.0
_DONE = {"FINISHED", "FAILED", "ABORTED"}
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refused(fn):
    """(code, message) of the refusal fn() raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _wait_for(ctx, read, ok, what: str, want_s: float):
    """Read until ok(value); pauses grow from 2 s to 20 s. Raise naming the last value."""
    limit = time.monotonic() + _cap(ctx, want_s)
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _until_allowed(call):
    """call(), retried on AccessDeniedException while a new role and its policy propagate."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if _code(exc) not in ("AccessDeniedException", "AccessDenied") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _remove_role(iam, name: str) -> None:
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchEntity":
            raise


def _remove_subnet_group(rs, name: str) -> None:
    for attempt in range(10):
        try:
            rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code(exc) == "ClusterSubnetGroupNotFoundFault":
                return
            if _code(exc) != "InvalidClusterSubnetGroupStateFault" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))


def _remove_cluster(ctx, rs, cluster: str) -> None:
    """Delete without a final snapshot, then wait until the cluster is no longer described."""
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return
            if _code(exc) != "InvalidClusterState" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))

    def absent():
        try:
            rs.describe_clusters(ClusterIdentifier=cluster)
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return True
            raise
        return False

    _wait_for(ctx, absent, bool, f"cluster {cluster} to be deleted", _CLUSTER_DELETE_WAIT_S)


def _tagged_role(ctx, iam, label: str, db_group: str, statements: list) -> tuple:
    """A role this account may assume, tagged with the database group, holding one inline policy."""
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _GROUP_TAG, "Value": db_group}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, name))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="data-api-reader",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return name, arn


def _data_client(ctx, role_arn: str, session: str):
    """(redshift-data client, caller ARN) for an assumed session of role_arn."""
    sts = ctx.client("sts")
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
    )
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    caller = ctx.client("sts", creds=keys).get_caller_identity()["Arn"]
    assert caller.endswith(f"/{session}") and ":assumed-role/" in caller, (
        f"the assumed session resolved to an unexpected principal shape ending {caller[-40:]!r}"
    )
    return ctx.client("redshift-data", creds=keys), caller


def _statement_id(answer: dict) -> str:
    """The Id an ExecuteStatement answer carries, which the API mints as a lowercase UUID."""
    sid = answer["Id"]
    assert isinstance(sid, str) and re.fullmatch(_UUID, sid), f"statement id shape was {sid!r}"
    return sid


def _settled(ctx, rsd, sid: str) -> dict:
    return _wait_for(
        ctx,
        lambda: rsd.describe_statement(Id=sid),
        lambda d: d["Status"] in _DONE,
        f"statement {sid} to settle",
        _SQL_WAIT_S,
    )


def _as_admin(ctx, rsd, cluster: str, sql: str) -> dict:
    sid = _statement_id(
        rsd.execute_statement(ClusterIdentifier=cluster, Database=_DB, DbUser=_ADMIN, Sql=sql)
    )
    done = _settled(ctx, rsd, sid)
    assert done["Status"] == "FINISHED", f"{sql!r} ended {done['Status']!r}: {done.get('Error')!r}"
    return done


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Data API caller whose role carries a RedshiftDbGroups tag but lacks redshift:JoinGroup is
    refused, while a twin role granted JoinGroup runs SQL as the user and reads through the group.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api-dbgroups.html
    """
    iam = ctx.client("iam")
    rs = ctx.client("redshift")
    rsd = ctx.client("redshift-data")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    cluster = ctx.unique_name("sim2real-xsvc-jg-").lower()
    db_group = "tagged_readers"
    prefix = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}"
    shared = [
        {
            "Effect": "Allow",
            "Action": [
                "redshift-data:ExecuteStatement",
                "redshift-data:DescribeStatement",
                "redshift-data:GetStatementResult",
            ],
            "Resource": "*",
        },
        {
            "Effect": "Allow",
            "Action": "redshift:GetClusterCredentials",
            "Resource": [f"{prefix}:dbuser:{cluster}/{_READER}", f"{prefix}:dbname:{cluster}/{_DB}"],
        },
    ]
    join = {
        "Effect": "Allow",
        "Action": "redshift:JoinGroup",
        "Resource": f"{prefix}:dbgroup:{cluster}/{db_group}",
    }
    # Both roles exist before the cluster, so its provisioning covers IAM propagation.
    _, joiner_arn = _tagged_role(ctx, iam, "jg-yes", db_group, shared + [join])
    plain_name, plain_arn = _tagged_role(ctx, iam, "jg-no", db_group, shared)

    subnets = ctx.unique_name("sim2real-xsvc-jg-sng-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnets,
        Description="sim2real data api group join",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(rs, subnets))
    rs.create_cluster(
        ClusterIdentifier=cluster,
        ClusterType="single-node",
        NodeType="ra3.large",
        DBName=_DB,
        MasterUsername=_ADMIN,
        MasterUserPassword="Qw7" + ctx.unique_name("k").replace("-", "")[:20],
        PubliclyAccessible=False,
        ClusterSubnetGroupName=subnets,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rs, cluster))
    _wait_for(
        ctx,
        lambda: rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"],
        lambda s: s == "available",
        f"cluster {cluster} to be available",
        _CLUSTER_READY_WAIT_S,
    )

    table = "group_only_ledger"
    for sql in (
        f"create group {db_group}",
        f"create user {_READER} password disable",
        f"create table {table} (n int)",
        f"insert into {table} values (3), (5), (8)",
        f"revoke all on {table} from public",
        f"grant select on {table} to group {db_group}",
    ):
        _as_admin(ctx, rsd, cluster, sql)
    query = f"select sum(n) from {table}"

    joiner, _ = _data_client(ctx, joiner_arn, "with-join-group")
    sid = _statement_id(_until_allowed(
        lambda: joiner.execute_statement(
            ClusterIdentifier=cluster, Database=_DB, DbUser=_READER, Sql=query
        )
    ))
    done = _settled(ctx, joiner, sid)
    assert done["Status"] == "FINISHED", (
        f"the role granted JoinGroup must read the group-only table, got {done['Status']!r} "
        f"error {done.get('Error')!r}"
    )
    rows = joiner.get_statement_result(Id=sid)["Records"]
    assert rows == [[{"longValue": 16}]], f"the group's read summed {rows!r}, expected 16"

    plain, caller = _data_client(ctx, plain_arn, "without-join-group")
    group_arn = f"{prefix}:dbgroup:{cluster}/{db_group}"
    head = (
        f"User: {caller} is not authorized to perform: redshift:JoinGroup on resource: {group_arn} "
        f"because no identity-based policy allows the redshift:JoinGroup action "
        f"(Service: Redshift, Status Code: 403, Request ID: "
    )
    # The request id is minted per call and the attempt counter belongs to the service's own
    # client: both are read by shape, and the exact service message is matched around them.
    minted = re.compile(_UUID + r"\) \(SDK Attempt Count: (\d+)\)")

    def ask():
        return plain.execute_statement(
            ClusterIdentifier=cluster, Database=_DB, DbUser=_READER, Sql=query
        )

    code, message = _refused(ask)
    assert code == "ValidationException", f"the role without JoinGroup was refused {code!r}"
    rest = minted.fullmatch(message[len(head):]) if message.startswith(head) else None
    assert rest, f"the JoinGroup refusal read {message!r}"
    tail = f") (SDK Attempt Count: {rest.group(1)})"
    assert message.startswith(head) and message.endswith(tail), (
        f"the JoinGroup refusal read {message!r}"
    )

    # Granting the one missing action lets the identical call through and read via the group.
    iam.put_role_policy(
        RoleName=plain_name,
        PolicyName="data-api-reader",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": shared + [join]}),
    )
    started = None
    for attempt in range(10):
        try:
            started = ask()
            break
        except ClientError as exc:
            held = exc.response["Error"]["Message"]
            if _code(exc) != "ValidationException" or not held.startswith(head) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    granted = _statement_id(started)
    redone = _settled(ctx, plain, granted)
    assert redone["Status"] == "FINISHED", (
        f"after JoinGroup was granted the read ended {redone['Status']!r}: {redone.get('Error')!r}"
    )
    again = plain.get_statement_result(Id=granted)["Records"]
    assert again == [[{"longValue": 16}]], f"after the grant the group's read summed {again!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
