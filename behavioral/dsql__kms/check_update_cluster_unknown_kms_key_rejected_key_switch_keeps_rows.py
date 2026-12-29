"""update-cluster-unknown-kms-key-rejected-key-switch-keeps-rows."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "update-cluster-unknown-kms-key-rejected-key-switch-keeps-rows"
GROUP = "encryption"
SERVICES = ["dsql", "kms"]

# Cluster creation and a key change settle asynchronously; deletion too.
_SETTLE_WAIT_S = 600.0
_SWITCH_WAIT_S = 1400.0
_DELETE_WAIT_S = 420.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it was accepted: {answer!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _wait_settled(ctx, dsql, cluster_id: str, want, *, budget_s: float) -> dict:
    """GetCluster until the cluster is ACTIVE, its encryption ENABLED and ``want(details)`` holds."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    last, pause = None, 2.0
    while True:
        last = dsql.get_cluster(identifier=cluster_id)
        details = last.get("encryptionDetails") or {}
        if (last["status"] == "ACTIVE" and details.get("encryptionStatus") == "ENABLED"
                and want(details)):
            return last
        if last["status"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(
                f"cluster never settled: status {last['status']!r}, encryption {details!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)  # a key change takes many minutes; keep reads few


def _key_policy(account: str, partition: str, *, dsql_may_use: bool) -> str:
    """This account administers the key; DSQL may use it for this account's clusters, if asked."""
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if dsql_may_use:
        scoped = {"StringEquals": {"aws:SourceAccount": account}}
        statements += [
            {"Sid": "DsqlUsesKey", "Effect": "Allow",
             "Principal": {"Service": "dsql.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt",
                        "kms:ReEncryptFrom", "kms:ReEncryptTo"],
             "Resource": "*", "Condition": scoped},
            {"Sid": "DsqlDescribesKey", "Effect": "Allow",
             "Principal": {"Service": "dsql.amazonaws.com"},
             "Action": "kms:DescribeKey", "Resource": "*", "Condition": scoped},
        ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _new_key(ctx, kms, label: str, policy: str) -> str:
    """A symmetric customer managed key, scheduled for deletion at the end; returns its ARN."""
    meta = kms.create_key(
        Policy=policy,
        Description=f"sim2real-xsvc {label}",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    return meta["Arn"]


def _alias_target(kms, alias: str) -> str:
    """The key ARN ``alias`` names, read once the new alias is visible (at most 10 reads)."""
    for attempt in range(10):
        try:
            return kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or attempt == 9:
                raise
            time.sleep(2.0)
    raise AssertionError("unreachable")


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _drop_cluster(ctx, dsql, cluster_id: str) -> None:
    """Lift deletion protection, delete, and wait until GetCluster no longer finds it."""
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0
    try:
        while dsql.get_cluster(identifier=cluster_id)["status"] in ("CREATING", "UPDATING"):
            if time.monotonic() > deadline:
                break
            time.sleep(pause)
            pause = min(pause * 1.5, 15.0)
        dsql.update_cluster(identifier=cluster_id, deletionProtectionEnabled=False)
        dsql.delete_cluster(identifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    pause = 2.0
    while True:
        try:
            status = dsql.get_cluster(identifier=cluster_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {status!r} after {_DELETE_WAIT_S:.0f}s of delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _connect(ctx, psycopg, dsql, endpoint: str):
    """A fresh SQL session as admin; retried while the endpoint starts accepting sessions."""
    host, port = ctx.endpoint_host(endpoint, 5432)
    last = None
    for attempt in range(8):
        token = dsql.generate_db_connect_admin_auth_token(
            Hostname=endpoint, Region=ctx.region, ExpiresIn=900
        )
        try:
            return psycopg.connect(host=host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20)
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"no SQL session opened on the cluster endpoint: {last}")


def _rows(ctx, psycopg, dsql, endpoint: str, table: str) -> list:
    conn = _connect(ctx, psycopg, dsql, endpoint)
    try:
        with conn.cursor() as cur:
            cur.execute(f"SELECT id, note FROM {table} ORDER BY id")
            return [tuple(r) for r in cur.fetchall()]
    finally:
        conn.close()


def _insert(ctx, psycopg, dsql, endpoint: str, sql: str, params=None) -> None:
    conn = _connect(ctx, psycopg, dsql, endpoint)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def _accepted_once_policy_lands(fn):
    """Call ``fn`` until a key policy change reaches DSQL: retry its AccessDenied, at most 10 times."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))
    raise AssertionError("unreachable")


_NO_DSQL_GRANT = (
    "AccessDeniedException",
    "Aurora DSQL doesn't have permission to use the KMS key in this Region. Add the DSQL service "
    "principal to the key policy of your customer managed key and try again.",
)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateCluster to an unknown key, or to one whose policy omits DSQL, is refused and the key
    stays; once the key policy admits DSQL the same update replaces the key with rows intact.

    Reference: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/data-encryption.html
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    first_arn = _new_key(ctx, kms, "first cluster key",
                         _key_policy(ctx.account, partition, dsql_may_use=True))
    second_arn = _new_key(ctx, kms, "replacement cluster key",
                          _key_policy(ctx.account, partition, dsql_may_use=False))
    alias = f"alias/{ctx.unique_name('sim2real-xsvc-dsql-')}"
    kms.create_alias(AliasName=alias, TargetKeyId=second_arn)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))

    created = dsql.create_cluster(
        deletionProtectionEnabled=False,
        kmsEncryptionKey=first_arn,
        tags={"sim2real": CHECK, "Name": ctx.unique_name("sim2real-xsvc-dsql-")},
    )
    cluster_id = created["identifier"]
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(ctx, dsql, c))
    assert re.fullmatch(r"[a-z0-9]{26}", cluster_id), (
        f"CreateCluster returned an identifier outside ^[a-z0-9]{{26}}$: {cluster_id!r}"
    )
    arn = created["arn"]
    assert arn == f"arn:{partition}:dsql:{ctx.region}:{ctx.account}:cluster/{cluster_id}", (
        f"CreateCluster returned an ARN of unexpected form for id {cluster_id!r}: {arn!r}"
    )

    active = _wait_settled(ctx, dsql, cluster_id, lambda d: True, budget_s=_SETTLE_WAIT_S)
    enc = active["encryptionDetails"]
    assert (enc["encryptionType"], enc.get("kmsKeyArn")) == (
        "CUSTOMER_MANAGED_KMS_KEY", first_arn
    ), f"expected the cluster under the key it was created with, GetCluster reports {enc!r}"
    endpoint = active["endpoint"]
    assert isinstance(endpoint, str) and endpoint.split(".")[0] == cluster_id, (
        f"GetCluster endpoint does not lead with the cluster id {cluster_id!r}: {endpoint!r}"
    )

    table = ctx.unique_name("sim2real_keyed_").replace("-", "_")
    _insert(ctx, psycopg, dsql, endpoint,
            f"CREATE TABLE {table} (id INTEGER PRIMARY KEY, note TEXT NOT NULL)")
    _insert(ctx, psycopg, dsql, endpoint,
            f"INSERT INTO {table} (id, note) VALUES (%s, %s)", (1, "written-under-first-key"))

    # A well-formed key ARN in this account and Region that KMS never issued.
    missing_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    got = _refusal(lambda: dsql.update_cluster(identifier=cluster_id,
                                               kmsEncryptionKey=missing_arn))
    expected = (
        "ValidationException",
        f"AWS KMS key {missing_arn} not found. Verify the key ID or ARN and ensure the key "
        "exists in your AWS account and Region.",
    )
    assert got == expected, f"expected {expected!r} for an unknown key, got {got!r}"

    # A key that exists but whose policy grants DSQL nothing, named by its alias.
    resolved = _alias_target(kms, alias)
    assert resolved == second_arn, f"the alias resolves to {resolved!r}, not the key it targets"
    got = _refusal(lambda: dsql.update_cluster(identifier=cluster_id, kmsEncryptionKey=alias))
    assert got == _NO_DSQL_GRANT, f"expected {_NO_DSQL_GRANT!r} for the ungranted key, got {got!r}"
    kept = dsql.get_cluster(identifier=cluster_id)["encryptionDetails"]
    assert (kept["encryptionType"], kept.get("kmsKeyArn"), kept["encryptionStatus"]) == (
        "CUSTOMER_MANAGED_KMS_KEY", first_arn, "ENABLED"
    ), f"the refused updates changed the cluster's encryption: {kept!r}"

    # Restore the one missing grant; the identical update is then accepted.
    kms.put_key_policy(KeyId=second_arn, PolicyName="default",
                       Policy=_key_policy(ctx.account, partition, dsql_may_use=True))
    _accepted_once_policy_lands(
        lambda: dsql.update_cluster(identifier=cluster_id, kmsEncryptionKey=alias))
    # Switching keys takes no downtime: the rows stay readable while the new key propagates.
    rows = _rows(ctx, psycopg, dsql, endpoint, table)
    assert rows == [(1, "written-under-first-key")], (
        f"rows read once the key switch was accepted differ from what was written: {rows!r}"
    )
    switched = _wait_settled(ctx, dsql, cluster_id,
                             lambda d: d.get("kmsKeyArn") == second_arn,
                             budget_s=_SWITCH_WAIT_S)
    assert switched["encryptionDetails"]["encryptionType"] == "CUSTOMER_MANAGED_KMS_KEY", (
        f"after the alias update GetCluster reports {switched['encryptionDetails']!r}"
    )
    _insert(ctx, psycopg, dsql, endpoint,
            f"INSERT INTO {table} (id, note) VALUES (%s, %s)", (2, "written-under-second-key"))
    rows = _rows(ctx, psycopg, dsql, endpoint, table)
    assert rows == [(1, "written-under-first-key"), (2, "written-under-second-key")], (
        f"rows read under the replacement key differ from what was written: {rows!r}"
    )

    _drop_cluster(ctx, dsql, cluster_id)
    gone = _refusal(lambda: dsql.get_cluster(identifier=cluster_id))
    absent = (
        "ResourceNotFoundException",
        f"The resource with ARN {arn} doesn't exist. Verify the ARN and try again.",
    )
    assert gone == absent, f"expected the deleted cluster to read {absent!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
