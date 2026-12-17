"""xsvc-rds-2-disabled-secret-cmk-blocks-credential-fetch-not-sql-login."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xsvc-rds-2-disabled-secret-cmk-blocks-credential-fetch-not-sql-login"
GROUP = "kms-key-state-enforcement"
SERVICES = ["kms", "rds", "secretsmanager"]

_SCENARIO = "rds-managed-secret-cmk-disabled-sql"
_USER = "sim2real"
_DB = "simparitydb"
_PORT = 5432
_TAGS = [
    {"Key": "sim2real", "Value": _SCENARIO},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-xsvc"},
]
#: Secrets Manager's code for GetSecretValue on a secret whose CMK is disabled.
_READ_REFUSED = "DecryptionFailure"


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:native",
    "net:private",
    "plane:data",
    "cap:c1",
    "cap:c5",
)
def run(ctx) -> None:
    """Disabling the CMK of an RDS-managed admin user secret makes GetSecretValue fail with
    DecryptionFailure while the engine still accepts the password and open sessions keep working;
    re-enabling returns the same password at the same VersionId.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html
    """
    import psycopg

    kms = ctx.client("kms")
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")

    key = kms.create_key(
        Description="sim2real xsvc check: disabled CMK on an RDS-managed secret vs SQL login",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _TAGS],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_id))
    ctx.on_cleanup(lambda: _enable_key(kms, key_id))

    subnet_group, sg_id = _network(ctx)
    engine = "postgres"
    version = _default_engine_version(rds, engine)
    klass = _orderable_class(rds, engine, version)

    inst_id = ctx.unique_name("sim2real-xsvc-sql-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_USER, DBName=_DB,
        ManageMasterUserPassword=True, MasterUserSecretKmsKeyId=key_arn,
        BackupRetentionPeriod=0, DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=1200, raise_on_leak=True))
    _wait_instance_available(rds, inst_id, timeout_s=_budget_s(ctx, 1080), ctx=ctx)
    inst = _poll_until(
        lambda: _instance(rds, inst_id) or {},
        lambda i: (i.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=_budget_s(ctx, 600), interval_s=2, description="MasterUserSecret.SecretStatus to be active",
        ctx=ctx,
    )
    secret = inst["MasterUserSecret"]
    assert secret.get("KmsKeyId") == key_arn, f"managed secret not under the CMK: {secret!r}"
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    before = sm.get_secret_value(SecretId=secret["SecretArn"])
    password = json.loads(before["SecretString"])["password"]

    session = _connect(psycopg, host_dial, port_dial, password, budget_s=_budget_s(ctx, 420), ctx=ctx)
    ctx.on_cleanup(session.close)
    _sql(session, "CREATE TABLE sim2real_probe (id int PRIMARY KEY, note text)")
    _sql(session, "INSERT INTO sim2real_probe VALUES (1, 'before-disable')")

    kms.disable_key(KeyId=key_id)
    _poll_until(
        lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
        lambda s: s == "Disabled",
        timeout_s=_budget_s(ctx, 60), interval_s=2, description=f"CMK {key_id} to report KeyState=Disabled",
        ctx=ctx,
    )
    code, msg = _poll_until(
        lambda: _error(lambda: sm.get_secret_value(SecretId=secret["SecretArn"])),
        lambda pair: pair[0] is not None,
        timeout_s=_budget_s(ctx, 120), interval_s=3,
        description="GetSecretValue to start refusing once the secret's CMK is disabled",
        ctx=ctx,
    )
    assert code == _READ_REFUSED, (
        f"fetching the RDS-managed secret under a DISABLED CMK must fail with {_READ_REFUSED}; "
        f"got {code!r}: {msg!r}"
    )
    # The embedded KMS request id differs per call: assert the text around it.
    assert msg.startswith(
        f"Secrets Manager can't decrypt the secret value: {key_arn} is disabled. (Service: AWSKMS; "
        "Status Code: 400; Error Code: DisabledException; Request ID: "
    ) and msg.endswith("; Proxy: null)"), msg

    # The engine's own authentication and open sessions are not gated by the secret's CMK.
    rows = _sql(session, "SELECT id, note FROM sim2real_probe ORDER BY id", fetch=True)
    assert rows == [(1, "before-disable")], (
        f"the session opened before the disable must still read its row; got {rows!r}"
    )
    _sql(session, "INSERT INTO sim2real_probe VALUES (2, 'while-disabled')")
    fresh = _connect(psycopg, host_dial, port_dial, password, budget_s=_budget_s(ctx, 120), ctx=ctx)
    try:
        seen = _sql(fresh, "SELECT id, note FROM sim2real_probe ORDER BY id", fetch=True)
    finally:
        fresh.close()
    assert seen == [(1, "before-disable"), (2, "while-disabled")], (
        f"a NEW login with the pre-disable password must succeed and see both rows -- the CMK on "
        f"the secret does not gate the database's own authentication; got {seen!r}"
    )

    # Control: after EnableKey the fetch returns the same credential.
    kms.enable_key(KeyId=key_id)
    _poll_until(
        lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled",
        timeout_s=_budget_s(ctx, 60), interval_s=2, description=f"CMK {key_id} to report KeyState=Enabled",
        ctx=ctx,
    )
    after = _poll_until(
        lambda: _value_or_none(lambda: sm.get_secret_value(SecretId=secret["SecretArn"])),
        lambda v: v is not None,
        timeout_s=_budget_s(ctx, 120), interval_s=3, description="GetSecretValue to succeed after EnableKey",
        ctx=ctx,
    )
    assert after["VersionId"] == before["VersionId"], (
        f"the disable/enable cycle must not mint a version: {after['VersionId']!r} != "
        f"{before['VersionId']!r}"
    )
    assert json.loads(after["SecretString"])["password"] == password, (
        "after EnableKey the managed secret must return the same password it held before"
    )

    # Delete the instance inline: an RDS delete takes minutes, longer than cleanup allows.
    session.close()
    _delete_instance(rds, inst_id, wait_s=_budget_s(ctx, 1200))


def _error(fn):
    """(code, message) of a ClientError, or (None, result) on success -- never a falsy code."""
    try:
        return None, fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message", "")


def _value_or_none(fn):
    try:
        return fn()
    except ClientError:
        return None


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(probe, predicate, *, timeout_s, interval_s, description, ctx=None):
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"waited {timeout_s:.0f}s for {description}; last saw {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _connect(psycopg, host, port, password, *, budget_s, ctx=None):
    """A real postgres session over TLS; endpoint warm-up is retried.

    Never connecting at all is reported as DATAPLANE_UNIMPLEMENTED."""
    deadline = time.monotonic() + budget_s
    while True:
        connect_timeout = max(2, int(min(20.0, deadline - time.monotonic())))
        try:
            conn = psycopg.connect(host=host, port=int(port), user=_USER, password=password,
                                    dbname=_DB, connect_timeout=connect_timeout, sslmode="require",
                                    cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"a postgres session to {host}:{port}: the run budget ended first; not graded") from exc
                raise AssertionError(
                    f"DATAPLANE_UNIMPLEMENTED: no postgres session to {host}:{port} within "
                    f"{budget_s:.0f}s: {exc!r}"
                ) from exc
            time.sleep(2)


def _sql(conn, statement, *, fetch=False):
    cur = conn.cursor()
    try:
        cur.execute(statement)
        return [tuple(r) for r in cur.fetchall()] if fetch else None
    finally:
        cur.close()


def _network(ctx):
    """A security group in the run's shared network admitting only the in-VPC runner to the DB
    port, and a DB subnet group over that network's private subnets."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real xsvc sql",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id),
        "InvalidGroup.NotFound", what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])
    name = ctx.unique_name("sim2real-xsvc-sng-")
    rds.create_db_subnet_group(DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real xsvc sql",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {name}"))
    return name, sg_id


def _retry_delete(fn, *gone, what, timeout_s=900):
    """Retry a delete until it succeeds or reports gone; raise on timeout rather than leak."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in gone:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {exc}") from exc
        time.sleep(2)


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable class for {engine} {version}: {sorted(classes)!r}")


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1080, ctx=None):
    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is None or i.get("DBInstanceStatus") in ("available", "failed"),
        timeout_s=timeout_s, interval_s=2, description=f"DB instance {inst_id} to be available",
        ctx=ctx,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} ended in {inst['DBInstanceStatus']!r}, not 'available'"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0, raise_on_leak=False):
    """Issue the delete, optionally waiting until it is gone; a wait that runs out raises only with
    ``raise_on_leak`` (the registered cleanup), so an in-run wait leaves the rest to that cleanup."""
    deadline = time.monotonic() + 600
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            inst = _instance(rds, inst_id)
            if inst is None:
                return
            if inst.get("DBInstanceStatus") == "deleting":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete DB instance {inst_id}: {exc}") from exc
            time.sleep(2)
    if wait_s:
        end = time.monotonic() + wait_s
        while _instance(rds, inst_id) is not None:
            if time.monotonic() >= end:
                if raise_on_leak:
                    raise RuntimeError(f"DB instance {inst_id} still present {wait_s:.0f}s after delete")
                return
            time.sleep(2)


def _enable_key(kms, key_id):
    try:
        kms.enable_key(KeyId=key_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise RuntimeError(f"could not re-enable CMK {key_id}: {exc}") from exc


def _schedule_key_deletion(kms, key_id):
    """7 days is the AWS minimum pending window; the key is reported as a leftover."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise RuntimeError(f"schedule_key_deletion({key_id}) failed: {exc}") from exc


# Resources in the VPC delete asynchronously and leave AWS-managed ENIs behind for a while, so
# network deletes wait (bounded) for those ENIs, retry DependencyViolation, and finally raise
# naming the ENIs still attached. The window is shared by all of one check's network deletes.
_NET_TEARDOWN_S = 1260.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
