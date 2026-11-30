"""master-password-rotation-invalidates-the-stale-secret-credential."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "master-password-rotation-invalidates-the-stale-secret-credential"
GROUP = 'iam-authentication'
SERVICES = ['rds', 'secretsmanager']

_DB = "simparitydb"
_USER = "sim2real"
#: The postgres FATAL text for an invalid password. psycopg exposes no SQLSTATE for a
#: connection-time refusal (`pgcode` and `diag.sqlstate` are None), so the server's FATAL message
#: is what _login_refusal classifies.
_PG_AUTH_FAILED = 'password authentication failed for user "{user}"'
_REFUSED_INVALID_PASSWORD = "invalid_password"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-xsvc"},
    {"Key": "sim2real", "Value": "managed-admin-password-rotation"},
]
_POLL_INTERVAL_S = 2.0


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


# ===== helpers =====
def _poll(fn, pred, *, timeout_s, interval_s=_POLL_INTERVAL_S):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1080, ctx=None):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    if (inst is None or inst.get("DBInstanceStatus") != "available") and ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"DB instance {inst_id} available: the run budget ended first; not graded")
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Instance teardown, retried so a throttle does not leak a billable instance. RDS removes
    the managed admin secret with the instance, so there is no separate secret delete."""
    deadline = time.monotonic() + 600
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id,
                SkipFinalSnapshot=True,
                DeleteAutomatedBackups=True,
            )
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"db instance {inst_id} was not deleted: {exc!r}") from exc
            time.sleep(_POLL_INTERVAL_S)
    if wait_s:
        last = _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=wait_s,
                     interval_s=_POLL_INTERVAL_S)
        if last is not None:
            raise RuntimeError(
                f"db instance {inst_id} was not deleted: still {last.get('DBInstanceStatus')!r} after {wait_s}s")


def _delete_sg(ec2, sg_id, *, timeout_s=900):
    """Delete a security group, retrying while a deleting DB instance still holds it."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
            last = exc
        if time.monotonic() >= deadline:
            raise RuntimeError(f"security group {sg_id} was not deleted: {last!r}") from last
        time.sleep(_POLL_INTERVAL_S)


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _secret_current(sm, secret_arn):
    """(VersionId, password) of the secret's AWSCURRENT version, parsed STRUCTURALLY.

    RDS writes a JSON document, and the password can contain punctuation any split would break on.
    """
    resp = sm.get_secret_value(SecretId=secret_arn)
    doc = json.loads(resp["SecretString"])
    assert doc.get("username") == _USER, (
        f"the managed MasterUserSecret must name the admin user {_USER!r}; it holds "
        f"{doc.get('username')!r}"
    )
    password = doc.get("password")
    assert isinstance(password, str) and password, (
        f"the managed MasterUserSecret carries no password: keys {sorted(doc)!r}"
    )
    return resp["VersionId"], password


def _pg_connect(host, port, dbname, *, password):
    """Open a real postgres connection as the admin user with *password*."""
    import psycopg
    # sslmode=require deliberately: with the default `prefer`, libpq retries WITHOUT encryption
    # after the encrypted attempt is refused, and RDS postgres (rds.force_ssl=1) then answers
    # "no pg_hba.conf entry ... no encryption" — burying the real reason under a second, unrelated
    # one. Requiring TLS makes the refusal single-valued.
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=password,
        dbname=dbname, connect_timeout=30, sslmode="require",
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _login_ok(host, port, dbname, *, password, budget_s=420, ctx=None):
    """Poll until a login with *password* succeeds, and return [(1,)] from SELECT 1."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = _pg_connect(host, port, dbname, password=password)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint warm-up / rotation lag, retried
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"login against {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"no login with the expected credential succeeded against {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(_POLL_INTERVAL_S)
            continue
        try:
            cur = conn.cursor()
            try:
                cur.execute("SELECT 1")
                return [tuple(r) for r in cur.fetchall()]
            finally:
                cur.close()
        finally:
            conn.close()


def _login_refusal(host, port, dbname, *, password):
    """Attempt a login expected to FAIL; return ``"invalid_password"`` for postgres's
    invalid-password FATAL, otherwise the verbatim refusal. Raises if the login succeeds.
    """
    try:
        conn = _pg_connect(host, port, dbname, password=password)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — the driver's own error carries the server's reason
        text = str(exc)
        if _PG_AUTH_FAILED.format(user=_USER) in text:
            return _REFUSED_INVALID_PASSWORD
        return f"refused for another reason: {text!r}"
    conn.close()
    raise AssertionError(
        "the pre-rotation credential was expected to be REFUSED but it still authenticates"
    )
# ===== end helpers =====


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """After an RDS-managed admin password rotation, the managed secret gets a new version and password
    that authenticates against postgres, while the previously fetched password is refused as invalid.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html"""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-xsvc-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=1200))

    inst = _wait_instance_available(rds, inst_id, timeout_s=_budget_s(ctx, 1080), ctx=ctx)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))
    managed = inst.get("MasterUserSecret") or {}
    secret_arn = managed.get("SecretArn")
    assert secret_arn, (
        f"ManageMasterUserPassword=True must produce a MasterUserSecret with a SecretArn; the "
        f"instance reports {managed!r}"
    )
    ready = _poll(
        lambda: (_instance(rds, inst_id) or {}).get("MasterUserSecret") or {},
        lambda m: m.get("SecretStatus") == "active",
        timeout_s=_budget_s(ctx, 600),
    )
    if ready.get("SecretStatus") != "active" and _budget_spent(ctx):
        raise TimeoutError(f"managed secret of {inst_id} active: the run budget ended first; not graded")
    assert ready.get("SecretStatus") == "active", (
        f"the managed MasterUserSecret never reached SecretStatus 'active': {ready!r}"
    )

    old_version, old_password = _secret_current(sm, secret_arn)
    before = _login_ok(addr_dial, port_dial, _DB, password=old_password, budget_s=_budget_s(ctx, 420), ctx=ctx)
    assert before == [(1,)], (
        f"the pre-rotation secret value must authenticate before the rotation, otherwise every "
        f"assertion below is vacuous; SELECT 1 returned {before!r}"
    )

    # --- The one thing that changes.
    rds.modify_db_instance(
        DBInstanceIdentifier=inst_id, RotateMasterUserPassword=True, ApplyImmediately=True
    )

    def _rotated():
        inst_now = _instance(rds, inst_id) or {}
        secret_now = inst_now.get("MasterUserSecret") or {}
        try:
            version_now, password_now = _secret_current(sm, secret_arn)
        except ClientError:
            return None
        return {
            "status": inst_now.get("DBInstanceStatus"),
            "secret_status": secret_now.get("SecretStatus"),
            "version": version_now,
            "password": password_now,
            "pending": inst_now.get("PendingModifiedValues") or {},
        }

    def _rotation_settled(s):
        return (bool(s) and s["version"] != old_version and s["secret_status"] == "active"
                and s["status"] == "available" and "MasterUserPassword" not in s["pending"])

    state = _poll(
        _rotated,
        _rotation_settled,
        timeout_s=_budget_s(ctx, 900),
    )
    if not _rotation_settled(state) and _budget_spent(ctx):
        raise TimeoutError(f"rotation of {secret_arn} settled: the run budget ended first; not graded")
    assert state is not None, "the instance disappeared while the rotation was in flight"
    new_version, new_password = state["version"], state["password"]
    assert new_version != old_version, (
        f"the secret was never rotated: GetSecretValue still returns VersionId {old_version!r} "
        f"and SecretStatus {state['secret_status']!r} after RotateMasterUserPassword"
    )
    assert new_password != old_password, (
        f"rotation produced a new secret VERSION carrying the SAME password "
        f"({new_password[:4]!r}...), so nothing was rotated"
    )

    # --- (c) positive control first: the new credential must work.
    fresh = _login_ok(addr_dial, port_dial, _DB, password=new_password, budget_s=_budget_s(ctx, 600), ctx=ctx)
    assert fresh == [(1,)], (
        f"the rotated credential does not authenticate against the engine: {fresh!r}"
    )

    # --- (a) + (b) the superseded credential must now be refused outright; checked after the new
    # one works so a transient mid-rotation window cannot pass for it.
    stale_refusal = _login_refusal(addr_dial, port_dial, _DB, password=old_password)
    assert stale_refusal == _REFUSED_INVALID_PASSWORD, (
        f"the pre-rotation credential must be refused by the engine as an invalid password; "
        f"instead the login was {stale_refusal}"
    )


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
