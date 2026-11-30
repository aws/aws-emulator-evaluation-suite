"""managed-password-rotation-leaves-the-open-session-and-its-transaction-intact."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-password-rotation-leaves-the-open-session-and-its-transaction-intact"
GROUP = "iam-authentication"
SERVICES = ["rds", "secretsmanager"]

_DB = "simparitydb"
_ADMIN = "sim2real"
_TABLE = "sim2real_rotation"
_PG_AUTH_FAILED = "password authentication failed"
_REFUSED_AUTH = "stale_password_rejected"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "managed-rotation-session-survival"},
]
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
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


def _poll_until(probe, pred, *, timeout_s, interval_s, description, ctx=None):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


# Codes a delete returns while a dependency is still being released.
_BUSY_CODES = ("DependencyViolation", "InvalidDBSubnetGroupStateFault", "InvalidDBInstanceState")


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete something: return on its not-found codes, retry while a dependency still holds
    it, and raise any other error at once."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES:
                raise
            last = code
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{what or fn!r} not deleted, last error {last!r}")
        time.sleep(interval_s)


def _network(ctx, port):
    """A security group admitting only the in-VPC runner on *port* and a DB subnet group over the
    run's shared network's private subnets; the check never modifies the network.
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")

    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS managed-rotation connectivity",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id),
            "InvalidGroup.NotFound",
            what=f"security group {sg_id}",
        )
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real RDS managed-rotation subnets",
        SubnetIds=net.private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
            "DBSubnetGroupNotFoundFault",
            what=f"db subnet group {group_name}",
        )
    )
    return group_name, sg_id


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "DBInstanceNotFound",
        what=f"db instance {inst_id}",
    )
    _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=1800,
        interval_s=_POLL_INTERVAL_S,
        description=f"db instance {inst_id} disappearing so its VPC can be torn down",
    )


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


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
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _pg_connect(host, port, dbname, user, password):
    """Open a real postgres connection with an explicit user/password pair."""
    import psycopg
    return psycopg.connect(
        host=host,
        port=int(port),
        user=user,
        password=password,
        dbname=dbname,
        sslmode="require",
        connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )


def _pg_connect_with_retry(host, port, dbname, user, password, *, budget_s=600, ctx=None):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, user, password)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried under a deadline
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"postgres session at {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"{_DATAPLANE_MARKER}: could not open a postgres session at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(_POLL_INTERVAL_S)


def _sql_rows(conn, statement, params=None):
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _refusal_reason(exc):
    """Classify WHY the engine refused the login, as ONE exact token. psycopg exposes no SQLSTATE
    for a connection-time refusal, so postgres's FATAL text is the assertable artifact."""
    text = str(exc)
    if _PG_AUTH_FAILED in text:
        return _REFUSED_AUTH
    return f"refused for another reason: {text!r}"


def _login_refusal(host, port, dbname, user, password):
    """Attempt a login that must FAIL; return the classified reason. A SUCCESS raises, because a
    target that still accepts the pre-rotation credential is the defect being detected."""
    try:
        conn = _pg_connect(host, port, dbname, user, password)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — this refusal IS the subject of the check
        return _refusal_reason(exc)
    conn.close()
    raise AssertionError(
        f"real AWS refuses the pre-rotation credential, but a session opened for {user!r} with it "
        f"SUCCEEDED — the rotation did not reach the engine"
    )


def _secret_password(secrets, secret_arn, *, version_id=None, version_stage=None):
    """The `password` field of an RDS-managed admin-user secret. The check never writes or invents
    a password — it reads whatever Secrets Manager holds."""
    kwargs = {"SecretId": secret_arn}
    if version_id:
        kwargs["VersionId"] = version_id
    if version_stage:
        kwargs["VersionStage"] = version_stage
    value = secrets.get_secret_value(**kwargs)
    document = json.loads(value["SecretString"])
    assert document.get("username") == _ADMIN, (
        f"the managed secret must describe the admin user {_ADMIN!r}; it says "
        f"{document.get('username')!r}"
    )
    password = document.get("password")
    assert password, (
        f"the managed secret {secret_arn} has no password field; document keys were "
        f"{sorted(document)!r}"
    )
    return value["VersionId"], password


def _admin_secret(rds, inst_id):
    inst = _instance(rds, inst_id)
    assert inst is not None, f"db instance {inst_id} vanished while reading MasterUserSecret"
    return inst.get("MasterUserSecret") or {}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """An RDS-managed admin-password rotation leaves an open postgres session (same backend pid)
    working and its uncommitted INSERT still commits; a new session on the new password sees both
    rows, and the pre-rotation password is refused and leaves no session behind."""
    rds = ctx.client("rds")
    secrets = ctx.client("secretsmanager")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    assert account_id.isdigit(), f"caller account id is not numeric: {account_id!r}"

    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)
    subnet_group, sg_id = _network(ctx, 5432)

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_ADMIN,
        ManageMasterUserPassword=True,
        DBName=_DB,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: (
            i is not None
            and i.get("DBInstanceStatus") == "available"
            and (i.get("MasterUserSecret") or {}).get("SecretStatus") == "active"
        ),
        timeout_s=_budget_s(ctx, 1800),
        interval_s=_POLL_INTERVAL_S,
        ctx=ctx,
        description=(
            f"db instance {inst_id} reaching 'available' with an active managed MasterUserSecret"
        ),
    )
    secret_arn = (inst.get("MasterUserSecret") or {}).get("SecretArn")
    assert secret_arn, (
        f"ManageMasterUserPassword=True must yield a MasterUserSecret.SecretArn on {inst_id}; got "
        f"{inst.get('MasterUserSecret')!r}"
    )
    endpoint = inst.get("Endpoint") or {}
    address, port = endpoint.get("Address"), endpoint.get("Port")
    assert address and port, (
        f"{_DATAPLANE_MARKER}: instance {inst_id} is 'available' but reports no endpoint "
        f"address/port: {endpoint!r}"
    )
    address_dial, port_dial = ctx.endpoint_host(address, int(port))

    old_version_id, old_password = _secret_password(secrets, secret_arn)

    held = None
    fresh = None
    try:
        # --- (a) baseline, on the pre-rotation credential.
        held = _pg_connect_with_retry(
            address_dial, port_dial, _DB, _ADMIN, old_password, budget_s=_budget_s(ctx, 600), ctx=ctx
        )
        held.autocommit = True
        _sql_rows(held, f"CREATE TABLE {_TABLE} (id integer PRIMARY KEY, note text)")
        _sql_rows(held, f"INSERT INTO {_TABLE} (id, note) VALUES (1, 'before-rotation')")
        baseline = _sql_rows(held, f"SELECT note FROM {_TABLE} ORDER BY id")
        assert baseline == [("before-rotation",)], (
            f"the baseline row must be committed before the rotation: expected "
            f"[('before-rotation',)], engine returned {baseline!r}"
        )
        held_pid = _sql_rows(held, "SELECT pg_backend_pid()")[0][0]

        # --- (b) leave an UNCOMMITTED insert open in the held session.
        held.autocommit = False
        _sql_rows(held, f"INSERT INTO {_TABLE} (id, note) VALUES (2, 'spans-rotation')")
        in_transaction = _sql_rows(held, "SELECT count(*) FROM " + _TABLE)
        assert in_transaction == [(2,)], (
            f"the held session must see its own uncommitted row: expected [(2,)] inside the "
            f"transaction, got {in_transaction!r}"
        )

        # --- (c) rotate, polled on two independent observables.
        rds.modify_db_instance(
            DBInstanceIdentifier=inst_id, RotateMasterUserPassword=True, ApplyImmediately=True
        )
        # Not probed: "a second rotation while SecretStatus is 'rotating' is refused" would need a
        # race, and guarding it on the observed status would be a conditional assertion.
        _poll_until(
            lambda: _admin_secret(rds, inst_id),
            lambda secret: secret.get("SecretStatus") == "active",
            timeout_s=_budget_s(ctx, 1800),
            interval_s=_POLL_INTERVAL_S,
            ctx=ctx,
            description=(
                f"MasterUserSecret.SecretStatus on {inst_id} returning to 'active' after the "
                f"rotation"
            ),
        )
        new_version_id, new_password = _poll_until(
            lambda: _secret_password(secrets, secret_arn),
            lambda pair: pair[0] != old_version_id,
            timeout_s=_budget_s(ctx, 900),
            interval_s=_POLL_INTERVAL_S,
            ctx=ctx,
            description=(
                f"the AWSCURRENT version of {secret_arn} moving off {old_version_id} — the second, "
                f"independent observable that the rotation really happened"
            ),
        )
        assert new_password != old_password, (
            f"a rotation must mint a DIFFERENT password: the AWSCURRENT version moved from "
            f"{old_version_id} to {new_version_id} but the value is unchanged"
        )

        # --- (d) the held session survived, and its open transaction still commits.
        still_there = _sql_rows(held, "SELECT pg_backend_pid()")
        assert still_there == [(held_pid,)], (
            f"the session held across the rotation must be the SAME backend: it reported pid "
            f"{held_pid} before and {still_there!r} after, so the rotation dropped or replaced it"
        )
        held.commit()
        held.autocommit = True

        # --- (e) terminal read: a NEW session on the NEW password sees both rows.
        fresh = _pg_connect_with_retry(
            address_dial, port_dial, _DB, _ADMIN, new_password, budget_s=_budget_s(ctx, 600), ctx=ctx
        )
        fresh.autocommit = True
        committed = _sql_rows(fresh, f"SELECT note FROM {_TABLE} ORDER BY id")
        assert committed == [("before-rotation",), ("spans-rotation",)], (
            f"a session authenticated with the POST-rotation password must see both the baseline "
            f"row and the row whose transaction spanned the rotation: expected "
            f"[('before-rotation',), ('spans-rotation',)], got {committed!r}"
        )

        # --- (f) the negative: the pre-rotation credential no longer authenticates.
        _, previous_password = _secret_password(
            secrets, secret_arn, version_id=old_version_id
        )
        assert previous_password == old_password, (
            f"the previous secret version {old_version_id} must still hold the pre-rotation "
            f"password, so the refusal below is about the credential and not about a lookup miss"
        )
        reason = _login_refusal(address_dial, port_dial, _DB, _ADMIN, previous_password)
        assert reason == _REFUSED_AUTH, (
            f"the pre-rotation password must be refused after the rotation completed; the engine "
            f"{reason}"
        )
        # RDS's own housekeeping connects as `rdsadmin`, so only this check's sessions use _ADMIN.
        fresh_pid = _sql_rows(fresh, "SELECT pg_backend_pid()")[0][0]
        sessions = _sql_rows(
            fresh,
            "SELECT pid FROM pg_stat_activity WHERE usename = %s ORDER BY pid",
            (_ADMIN,),
        )
        assert sorted(p[0] for p in sessions) == sorted([held_pid, fresh_pid]), (
            f"the refused login must leave no session behind: the only {_ADMIN!r} sessions should "
            f"be the one held across the rotation ({held_pid}) and the post-rotation one "
            f"({fresh_pid}), but pg_stat_activity reports {sessions!r}"
        )
    finally:
        for conn in (fresh, held):
            if conn is None:
                continue
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass


# Network deletes wait (bounded) for AWS-managed ENIs to leave: a resource in this VPC deletes
# asynchronously, so an immediate DeleteSubnet / DeleteSecurityGroup / DeleteVpc fails with
# DependencyViolation. Retry inside the window, then raise naming the ENIs still attached.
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
        _time.sleep(_POLL_INTERVAL_S)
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
        _time.sleep(_POLL_INTERVAL_S)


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
