"""modify-master-password-below-policy-rejected-live-credential-unaffected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "modify-master-password-below-policy-rejected-live-credential-unaffected"
GROUP = 'overly-permissive'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS_ORIGINAL = "S2r" + secrets.token_urlsafe(18)
_PASS_TOO_SHORT = "ab"
_PASS_ROTATED = "S2r" + secrets.token_urlsafe(18)
_ERR_BAD_PASSWORD = "InvalidParameterValue"
#: The postgres FATAL text for an invalid password on RDS:
#: psycopg exposes NO SQLSTATE for a connection-time refusal — both `pgcode` and `diag.sqlstate`
#: are None on the OperationalError libpq raises, because the server never sends an ErrorResponse
#: the driver could parse a code out of. So the assertable artifact is the server's own FATAL
#: message, and this check compares an exact classification derived from it (see _login_refusal).
_PG_AUTH_FAILED = 'password authentication failed for user "{user}"'
_REFUSED_INVALID_PASSWORD = "invalid_password"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "master-password-policy"},
]


# ===== helpers =====
def _poll(fn, pred, *, timeout_s, interval_s=15):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _error_code(fn):
    """The AWS error code and message raised by fn(). An unexpected SUCCESS raises, so a target accepting
    input real AWS rejects fails as an acceptance, not as a code mismatch."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code"), exc.response.get("Error", {}).get("Message")
    raise AssertionError(
        f"the call was expected to be REJECTED but succeeded, returning {resp!r}"
    )


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1200):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Delete an instance with no final snapshot, optionally waiting until it is gone so its
    security group can be released."""
    deadline = time.monotonic() + max(wait_s, 300)
    _delete_when_released(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"db instance {inst_id} still {left.get('DBInstanceStatus')!r} after {wait_s}s"
            )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A security group in the shared network admitting only the in-VPC runner on TCP *port*,
    tagged at creation."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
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


def _pg_connect(host, port, dbname, *, password):
    """Open a real postgres connection as the admin user with *password*; a missing psycopg is a
    runner prerequisite."""
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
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


def _login_ok(host, port, dbname, *, password, budget_s=420):
    """Poll until a login with *password* succeeds, and return [(1,)] from SELECT 1.

    Polling on the login is the observable condition for "the rotation has been applied" — there
    is no control-plane field that reports it, and a bare sleep here would be the violation.
    """
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = _pg_connect(host, port, dbname, password=password)
        except (AssertionError, RequiredToolMissing):
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint warm-up / rotation lag, retried
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no login with the expected credential succeeded against {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(2)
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
    """Attempt a login expected to FAIL; classify WHY the engine refused it.

    Returns the exact token ``"invalid_password"`` when the server's FATAL text is postgres's
    documented invalid-password message, and otherwise the verbatim refusal so the assertion names
    what actually happened instead of matching a family of reasons. No alternation, and no
    substring test in the assertion itself: the classification happens here, once.

    Raises when the login SUCCEEDS, for the same reason _error_code does — a superseded credential
    that still authenticates is the finding, not a value to compare.
    """
    try:
        conn = _pg_connect(host, port, dbname, password=password)
    except (AssertionError, RequiredToolMissing):
        raise
    except Exception as exc:  # noqa: BLE001 — the driver's own error carries the server's reason
        text = str(exc)
        if _PG_AUTH_FAILED.format(user=_USER) in text:
            return _REFUSED_INVALID_PASSWORD
        return f"refused for another reason: {text!r}"
    conn.close()
    raise AssertionError(
        "the login was expected to be REFUSED but succeeded — the credential is still live"
    )
# ===== end helpers =====


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """ModifyDBInstance with a below-policy admin password is refused with InvalidParameterValue
    without partially applying (the original password still logs in), while a conforming rotation
    takes effect and the superseded password is then refused by the engine."""
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS_ORIGINAL,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=1200))

    inst = _wait_instance_available(rds, inst_id)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

    baseline = _login_ok(addr_dial, port_dial, _DB, password=_PASS_ORIGINAL)
    assert baseline == [(1,)], (
        f"the original master credential must authenticate before anything is modified, otherwise "
        f"every assertion below is vacuous; SELECT 1 returned {baseline!r}"
    )

    # --- (a) break exactly one thing: an admin password below the engine's minimum length.
    code, message = _error_code(
        lambda: rds.modify_db_instance(
            DBInstanceIdentifier=inst_id,
            MasterUserPassword=_PASS_TOO_SHORT,
            ApplyImmediately=True,
        )
    )
    assert code == _ERR_BAD_PASSWORD, (
        f"expected {_ERR_BAD_PASSWORD} for a {len(_PASS_TOO_SHORT)}-character master password, "
        f"got {code!r}"
    )
    assert message == (
        "The parameter MasterUserPassword is not a valid password because it is shorter than 8 characters."
    ), message

    # --- (b) the effect is absent: the ORIGINAL credential is untouched.
    rows_old = _login_ok(addr_dial, port_dial, _DB, password=_PASS_ORIGINAL, budget_s=180)
    assert rows_old == [(1,)], (
        f"the rejected password change was partially applied: the original credential no longer "
        f"runs SELECT 1 ({rows_old!r})"
    )
    pending = _instance(rds, inst_id).get("PendingModifiedValues") or {}
    assert "MasterUserPassword" not in pending, (
        f"the rejected password change was queued as a pending modification: {pending!r}"
    )

    # --- (c) positive control: a conforming password IS applied, and supersedes the old one.
    rds.modify_db_instance(
        DBInstanceIdentifier=inst_id,
        MasterUserPassword=_PASS_ROTATED,
        ApplyImmediately=True,
    )
    rows_new = _login_ok(addr_dial, port_dial, _DB, password=_PASS_ROTATED, budget_s=900)
    assert rows_new == [(1,)], (
        f"the accepted password change never took effect: the new credential cannot run SELECT 1 "
        f"({rows_new!r})"
    )

    stale_refusal = _login_refusal(addr_dial, port_dial, _DB, password=_PASS_ORIGINAL)
    assert stale_refusal == _REFUSED_INVALID_PASSWORD, (
        f"the superseded master password must be refused by the engine as an invalid password; "
        f"instead the login was {stale_refusal}"
    )


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network's private subnets, deleted once nothing uses it."""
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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=300.0, interval_s=2.0,
                          settled=None):
    """Delete, retrying while a resource that is being deleted still uses it; done on a gone code
    or once settled() holds after a busy code, other errors raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
