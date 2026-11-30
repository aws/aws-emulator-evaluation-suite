"""native-cql-query-on-absent-table-rejected."""
from __future__ import annotations

import importlib.util
import json
import re
import ssl
import time

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "native-cql-query-on-absent-table-rejected"
GROUP = "native-protocol"
SERVICES = ["keyspaces"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_CQL_SERVICE = "cassandra.amazonaws.com"
_INVALID_QUERY = 0x2200
_SUMMARY = re.compile(r'Error from server: code=([0-9a-f]{4}) \[[^\]]*\] message="(.*)"', re.S)
_SCHEMA = {
    "allColumns": [{"name": "id", "type": "text"}, {"name": "note", "type": "text"}],
    "partitionKeys": [{"name": "id"}],
}


def _not_found_ok(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_user(iam, user: str) -> None:
    """Credentials and inline policies block DeleteUser, so they go first."""
    listed = iam.list_service_specific_credentials(UserName=user, ServiceName=_CQL_SERVICE)
    for c in listed["ServiceSpecificCredentials"]:
        iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=c["ServiceSpecificCredentialId"]
        )
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        iam.delete_user_policy(UserName=user, PolicyName=name)
    iam.delete_user(UserName=user)


def _cql_user(ctx, keyspace: str) -> tuple[str, str]:
    """A user scoped to every table of one keyspace, holding a CQL password credential."""
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-cqlabsent-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_not_found_ok(lambda u=user: _remove_user(iam, u), "NoSuchEntity"))
    ks_arn = f"arn:aws:cassandra:{ctx.region}:{ctx.account}:/keyspace/{keyspace}/"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["cassandra:Select", "cassandra:Modify"],
                "Resource": [ks_arn, ks_arn + "table/*"],
            },
            {
                "Effect": "Allow",
                "Action": "cassandra:Select",
                "Resource": f"arn:aws:cassandra:{ctx.region}:{ctx.account}:/keyspace/system*",
            },
        ],
    }
    iam.put_user_policy(UserName=user, PolicyName="keyspace-rw", PolicyDocument=json.dumps(policy))
    made = iam.create_service_specific_credential(UserName=user, ServiceName=_CQL_SERVICE)
    cred = made["ServiceSpecificCredential"]
    return cred["ServiceUserName"], cred["ServicePassword"]


def _until(ctx, label: str, cond, budget_s: float = 300.0):
    """Re-read ``cond`` every 2 s until truthy; raise naming ``label`` when the wait runs out."""
    left = ctx.time_left()
    end = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        value = cond()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label} never held within the wait")
        time.sleep(2)


def _present(read) -> bool:
    try:
        read()
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _active(ks, keyspace: str, table: str) -> bool:
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"] == "ACTIVE"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _session(ctx, username: str, password: str):
    """Connect over TLS on 9142; reconnect with backoff while the new password propagates."""
    from cassandra import ConsistencyLevel
    from cassandra.auth import PlainTextAuthProvider
    from cassandra.cluster import Cluster, NoHostAvailable

    host, port = ctx.service_host(f"cassandra.{ctx.region}.amazonaws.com", 9142)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    failure = None
    for n in range(10):
        cluster = Cluster(
            [host],
            port=port,
            ssl_context=tls,
            auth_provider=PlainTextAuthProvider(username=username, password=password),
            protocol_version=4,
        )
        try:
            sess = cluster.connect()
        except NoHostAvailable as exc:
            cluster.shutdown()
            failure = exc
            time.sleep(min(2 * 2**n, 30))
            continue
        sess.default_consistency_level = ConsistencyLevel.LOCAL_QUORUM
        return cluster, sess
    raise AssertionError(f"could not open a CQL session on {host}:{port}: {failure!r}")


def _split_refusal(exc) -> tuple[int, str]:
    """The driver renders a server ERROR frame as ``code=XXXX [kind] message="..."``."""
    text = str(exc)
    found = _SUMMARY.fullmatch(text)
    assert found, f"the server refusal is not an ERROR frame summary: {text!r}"
    return int(found.group(1), 16), found.group(2)


def _refusal(run_cql) -> tuple[int, str]:
    """The (protocol error code, message) a CQL statement is refused with; success raises."""
    from cassandra import RequestValidationException

    try:
        result = run_cql()
    except RequestValidationException as exc:
        return _split_refusal(exc)
    raise AssertionError(f"the statement was accepted, returning {list(result)!r}")


def _delete_keyspace(ks, keyspace: str) -> None:
    """DeleteKeyspace drops its tables as well; return once GetKeyspace stops finding it."""
    ks.delete_keyspace(keyspaceName=keyspace)
    end = time.monotonic() + 240
    while True:
        if not _present(lambda: ks.get_keyspace(keyspaceName=keyspace)):
            return
        if time.monotonic() > end:
            raise AssertionError(f"keyspace {keyspace} still present after DeleteKeyspace")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """Over CQL, a SELECT or INSERT naming a table the keyspace lacks is refused as an invalid query
    and writes nothing, while its sibling table answers; once created, the identical SELECT works.
    """
    missing = [m for m in ("cassandra",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    ks = ctx.client("keyspaces")
    keyspace = ctx.unique_name("sim2real_absent_")
    known, absent = "present_tbl", "later_tbl"
    username, password = _cql_user(ctx, keyspace)

    ks.create_keyspace(keyspaceName=keyspace, tags=_TAG)
    ctx.on_cleanup(
        _not_found_ok(lambda k=keyspace: _delete_keyspace(ks, k), "ResourceNotFoundException")
    )
    _until(ctx, "keyspace visible", lambda: _present(lambda: ks.get_keyspace(keyspaceName=keyspace)))
    ks.create_table(keyspaceName=keyspace, tableName=known, schemaDefinition=_SCHEMA, tags=_TAG)
    _until(ctx, f"{known} ACTIVE", lambda: _active(ks, keyspace, known))

    cluster, session = _session(ctx, username, password)
    ctx.on_cleanup(cluster.shutdown)

    # Positive control: the same statements against the table that exists.
    session.execute(f"INSERT INTO {keyspace}.{known} (id, note) VALUES ('k1', 'kept')")
    control = [(r.id, r.note) for r in session.execute(f"SELECT id, note FROM {keyspace}.{known}")]
    assert control == [("k1", "kept")], f"SELECT on the existing table returned {control!r}"

    select_absent = f"SELECT id, note FROM {keyspace}.{absent}"
    expected = (_INVALID_QUERY, f"unconfigured table {keyspace}.{absent}")
    got = _refusal(lambda: session.execute(select_absent))
    assert got == expected, f"SELECT on a missing table was refused with {got!r}, expected {expected!r}"
    got = _refusal(
        lambda: session.execute(f"INSERT INTO {keyspace}.{absent} (id, note) VALUES ('k2', 'lost')")
    )
    assert got == expected, f"INSERT into a missing table was refused with {got!r}, expected {expected!r}"

    try:
        ks.get_table(keyspaceName=keyspace, tableName=absent)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == ("ResourceNotFoundException", f"unconfigured table {absent}"), (
            f"GetTable on the missing table answered {err!r}"
        )
    else:
        raise AssertionError(f"GetTable found {absent} although no one created it")

    # Restore: create the table, then the identical SELECT is served and shows the refused
    # INSERT left nothing behind.
    ks.create_table(keyspaceName=keyspace, tableName=absent, schemaDefinition=_SCHEMA, tags=_TAG)
    _until(ctx, f"{absent} ACTIVE", lambda: _active(ks, keyspace, absent))
    from cassandra import InvalidRequest

    def _served():
        try:
            return [list(session.execute(select_absent))]
        except InvalidRequest as exc:
            # The endpoint may learn of a just-created table a moment after GetTable does.
            if _split_refusal(exc) == expected:
                return None
            raise

    rows = _until(ctx, f"SELECT on {absent} being served", _served, budget_s=120)[0]
    assert rows == [], f"the re-created table holds {rows!r}; the refused INSERT must write nothing"

    still = [(r.id, r.note) for r in session.execute(f"SELECT id, note FROM {keyspace}.{known}")]
    assert still == [("k1", "kept")], f"the existing table changed to {still!r}"
    cluster.shutdown()
    _delete_keyspace(ks, keyspace)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
