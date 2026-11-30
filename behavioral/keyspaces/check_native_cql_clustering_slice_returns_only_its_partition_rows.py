"""native-cql-clustering-slice-returns-only-its-partition-rows."""
from __future__ import annotations

import importlib.util
import json
import ssl
import time

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "native-cql-clustering-slice-returns-only-its-partition-rows"
GROUP = "native-protocol"
SERVICES = ["keyspaces"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_CQL_SERVICE = "cassandra.amazonaws.com"
# Inserted out of clustering order on purpose: what comes back is the table's order, not ours.
_HOT_ROWS = [(4, "d"), (1, "a"), (6, "f"), (3, "c"), (5, "e"), (2, "b")]
_COLD_ROWS = [(3, "x"), (9, "y")]


def _gone_after(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_login(iam, user: str) -> None:
    """Remove the login's credentials and inline policy, then the user they block."""
    for c in iam.list_service_specific_credentials(UserName=user, ServiceName=_CQL_SERVICE)[
        "ServiceSpecificCredentials"
    ]:
        iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=c["ServiceSpecificCredentialId"]
        )
    for policy in iam.list_user_policies(UserName=user)["PolicyNames"]:
        iam.delete_user_policy(UserName=user, PolicyName=policy)
    iam.delete_user(UserName=user)


def _make_login(ctx, keyspace: str) -> tuple[str, str]:
    """An IAM user allowed to read and write this keyspace, with a CQL username and password."""
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-cqlslice-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_after(lambda u=user: _drop_login(iam, u), "NoSuchEntity"))
    scope = f"arn:aws:cassandra:{ctx.region}:{ctx.account}:/keyspace/{keyspace}/"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["cassandra:Select", "cassandra:Modify"],
                "Resource": [scope, scope + "table/*"],
            },
            {
                "Effect": "Allow",
                "Action": "cassandra:Select",
                "Resource": f"arn:aws:cassandra:{ctx.region}:{ctx.account}:/keyspace/system*",
            },
        ],
    }
    iam.put_user_policy(UserName=user, PolicyName="cql-rw", PolicyDocument=json.dumps(doc))
    cred = iam.create_service_specific_credential(UserName=user, ServiceName=_CQL_SERVICE)[
        "ServiceSpecificCredential"
    ]
    return cred["ServiceUserName"], cred["ServicePassword"]


def _await(ctx, what: str, probe, budget_s: float = 300.0):
    """Poll ``probe`` until it returns a truthy value; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within the wait")
        time.sleep(2)


def _table_status(ks, keyspace: str, table: str):
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"] == "ACTIVE"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _keyspace_listed(ks, keyspace: str) -> bool:
    try:
        ks.get_keyspace(keyspaceName=keyspace)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _open_session(ctx, username: str, password: str):
    """A TLS CQL session as the login; retries only while IAM has not yet accepted the password."""
    from cassandra import ConsistencyLevel
    from cassandra.auth import PlainTextAuthProvider
    from cassandra.cluster import Cluster, NoHostAvailable

    host, port = ctx.service_host(f"cassandra.{ctx.region}.amazonaws.com", 9142)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    last = None
    for attempt in range(10):
        cluster = Cluster(
            [host],
            port=port,
            ssl_context=tls,
            auth_provider=PlainTextAuthProvider(username=username, password=password),
            protocol_version=4,
        )
        try:
            session = cluster.connect()
        except NoHostAvailable as exc:
            cluster.shutdown()
            last = exc
            time.sleep(min(2 * 2**attempt, 30))
            continue
        session.default_consistency_level = ConsistencyLevel.LOCAL_QUORUM
        return cluster, session
    raise AssertionError(f"no CQL session opened on {host}:{port} as the new login: {last!r}")


def _drop_keyspace(ks, keyspace: str) -> None:
    """DeleteKeyspace removes its tables too; wait until GetKeyspace no longer finds it."""
    ks.delete_keyspace(keyspaceName=keyspace)
    deadline = time.monotonic() + 240
    while True:
        if not _keyspace_listed(ks, keyspace):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace {keyspace} still listed after DeleteKeyspace")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """CQL reads of a table serve only its own rows: a clustering-range slice of one partition comes
    back in the declared order, reversed by ORDER BY, and a full scan returns exactly what was written.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/ordering-results.html
    """
    missing = [m for m in ("cassandra",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    ks = ctx.client("keyspaces")
    keyspace = ctx.unique_name("sim2real_slice_")
    table = "readings"
    username, password = _make_login(ctx, keyspace)

    ks.create_keyspace(keyspaceName=keyspace, tags=_TAG)
    ctx.on_cleanup(_gone_after(lambda k=keyspace: _drop_keyspace(ks, k), "ResourceNotFoundException"))
    _await(ctx, f"keyspace {keyspace} becoming visible", lambda: _keyspace_listed(ks, keyspace))
    ks.create_table(
        keyspaceName=keyspace,
        tableName=table,
        schemaDefinition={
            "allColumns": [
                {"name": "sensor", "type": "text"},
                {"name": "seq", "type": "int"},
                {"name": "reading", "type": "text"},
            ],
            "partitionKeys": [{"name": "sensor"}],
            "clusteringKeys": [{"name": "seq", "orderBy": "ASC"}],
        },
        tags=_TAG,
    )
    _await(ctx, f"table {table} reaching ACTIVE", lambda: _table_status(ks, keyspace, table))

    cluster, session = _open_session(ctx, username, password)
    ctx.on_cleanup(cluster.shutdown)
    target = f"{keyspace}.{table}"
    write = session.prepare(f"INSERT INTO {target} (sensor, seq, reading) VALUES (?, ?, ?)")
    for seq, reading in _HOT_ROWS:
        session.execute(write, ("hot", seq, reading))
    for seq, reading in _COLD_ROWS:
        session.execute(write, ("cold", seq, reading))

    lo, hi = 2, 5
    expected_slice = sorted((s, r) for s, r in _HOT_ROWS if lo < s <= hi)
    slice_cql = f"SELECT seq, reading FROM {target} WHERE sensor = 'hot' AND seq > {lo} AND seq <= {hi}"
    got_slice = [(row.seq, row.reading) for row in session.execute(slice_cql)]
    assert got_slice == expected_slice, (
        f"slice seq in ({lo}, {hi}] of partition 'hot' returned {got_slice!r}, "
        f"expected {expected_slice!r} in ascending clustering order"
    )

    got_reversed = [
        (row.seq, row.reading) for row in session.execute(slice_cql + " ORDER BY seq DESC")
    ]
    assert got_reversed == expected_slice[::-1], (
        f"the same slice with ORDER BY seq DESC returned {got_reversed!r}, "
        f"expected {expected_slice[::-1]!r}"
    )

    got_cold = [
        (row.seq, row.reading)
        for row in session.execute(f"SELECT seq, reading FROM {target} WHERE sensor = 'cold'")
    ]
    assert got_cold == sorted(_COLD_ROWS), (
        f"partition 'cold' returned {got_cold!r}, expected only its own rows {sorted(_COLD_ROWS)!r}"
    )

    got_all = sorted(
        (row.sensor, row.seq, row.reading)
        for row in session.execute(f"SELECT sensor, seq, reading FROM {target}")
    )
    expected_all = sorted(
        [("hot", s, r) for s, r in _HOT_ROWS] + [("cold", s, r) for s, r in _COLD_ROWS]
    )
    assert got_all == expected_all, (
        f"a full scan returned {got_all!r}, expected exactly the {len(expected_all)} written rows"
    )
    cluster.shutdown()

    _drop_keyspace(ks, keyspace)
    try:
        ks.get_table(keyspaceName=keyspace, tableName=table)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "ResourceNotFoundException",
            f"Keyspace {keyspace} does not exist",
        ), f"GetTable after DeleteKeyspace answered {(err['Code'], err['Message'])!r}"
    else:
        raise AssertionError(f"GetTable still returned {table} after its keyspace was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
