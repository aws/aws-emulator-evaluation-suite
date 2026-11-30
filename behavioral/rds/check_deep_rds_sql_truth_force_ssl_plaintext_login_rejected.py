"""deep-rds-sql-truth-force-ssl-plaintext-login-rejected."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-rds-sql-truth-force-ssl-plaintext-login-rejected"
GROUP = "tls-enforcement"
SERVICES = ["rds"]

_DB = "sqltruth"
_ADMIN = "sim2real"
_PORT = 5432
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deep-rds-sql-truth-force-ssl"},
]
#: The server's FATAL for a startup packet that matched no pg_hba line because it was not encrypted.
#: psycopg exposes no SQLSTATE for a connection-time refusal, so the text is classified ONCE into
#: one token and compared as a single value.
_HBA = "no pg_hba.conf entry"
_NO_ENC = "no encryption"
_REFUSED_PLAINTEXT = "refused_plaintext_by_pg_hba"


# ===== helpers =====
def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


_BUSY_CODES = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBClusterStateFault",
    "InvalidDBSubnetGroupStateFault", "InvalidDBParameterGroupState", "OperationAbortedException",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete; the tolerated not-found codes count as deleted, a refusal while a dependency is
    still being released is retried to the deadline, and every other error raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted: {code!r}") from exc
        time.sleep(interval_s)


def _password():
    """A fresh random admin password per run, so it is never a constant. Letters and digits
    only: RDS rejects / @ " and space."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(29))


def _network(ctx):
    """A security group admitting only the in-VPC runner on the DB port and a DB subnet group over
    the run's shared network's private subnets; the check never modifies the network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS SQL-truth data plane", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name, DBSubnetGroupDescription="sim2real SQL-truth subnets",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {group_name}"))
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
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True),
        "DBInstanceNotFound", what=f"db instance {inst_id}")
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=20, description=f"db instance {inst_id} disappearing")


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=engine, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable class for {engine} {version}: {sorted(classes)!r}")


def _pg_connect(host, port, password, *, sslmode, application_name="sim2real"):
    import psycopg

    conn = psycopg.connect(host=host, port=int(port), user=_ADMIN, password=password,
                            dbname=_DB, sslmode=sslmode, connect_timeout=30,
                            application_name=application_name,
                            cursor_factory=psycopg.ClientCursor)
    conn.autocommit = True
    return conn


def _sql_rows(conn, statement, params=None):
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _classify(exc):
    text = str(exc)
    if _HBA in text and _NO_ENC in text:
        return _REFUSED_PLAINTEXT
    return f"refused for another reason: {text!r}"


def _plaintext_outcome(host, port, password, marker):
    """Attempt a sslmode=disable login. Returns ('refused', reason) or ('admitted', ssl_flag)."""
    try:
        conn = _pg_connect(host, port, password, sslmode="disable", application_name=marker)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — the refusal IS the subject of the check
        return ("refused", _classify(exc))
    try:
        rows = _sql_rows(conn, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    finally:
        conn.close()
    return ("admitted", rows)


def _param(rds, pg_name, name):
    # No Source filter: a user-set value equal to the engine default is not reported under
    # Source="user" (measured: rds.force_ssl=1 on postgres18 read back as absent there).
    for page in rds.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=pg_name):
        for p in page.get("Parameters", []):
            if p["ParameterName"] == name:
                return p
    return None


def _apply_status(rds, inst_id, pg_name):
    inst = _instance(rds, inst_id) or {}
    for g in inst.get("DBParameterGroups", []):
        if g.get("DBParameterGroupName") == pg_name:
            return g.get("ParameterApplyStatus")
    return None
# ===== end helpers =====


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """rds.force_ssl=1 is enforced by the engine: a TLS login succeeds, a plaintext login is
    refused with the pg_hba "no encryption" FATAL and leaves no session, and setting
    rds.force_ssl=0 admits the same plaintext login, so the refusal is caused by the parameter."""
    rds = ctx.client("rds")
    engine = "postgres"
    ver = _default_engine_version(rds, engine)
    version, family = ver["EngineVersion"], ver["DBParameterGroupFamily"]
    klass = _orderable_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(DBParameterGroupName=pg_name, DBParameterGroupFamily=family,
                                  Description="sim2real force_ssl enforcement", Tags=_TAGS)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        "DBParameterGroupNotFound", what=f"db parameter group {pg_name}"))
    rds.modify_db_parameter_group(DBParameterGroupName=pg_name, Parameters=[{
        "ParameterName": "rds.force_ssl", "ParameterValue": "1", "ApplyMethod": "immediate"}])
    stored = _param(rds, pg_name, "rds.force_ssl")
    assert stored is not None and stored.get("ParameterValue") == "1", (
        f"rds.force_ssl must read back as '1' from {pg_name}; got {stored!r}")
    assert stored.get("ApplyType") == "dynamic", (
        f"rds.force_ssl must be a dynamic parameter in {family}; got {stored.get('ApplyType')!r}")

    inst_id = ctx.unique_name("sim2real-behav-ssl-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_ADMIN,
        MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], DBParameterGroupName=pg_name, BackupRetentionPeriod=0,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1500, interval_s=20, description=f"db instance {inst_id} reaching 'available'")
    _poll_until(lambda: _apply_status(rds, inst_id, pg_name), lambda s: s == "in-sync",
                timeout_s=600, interval_s=15,
                description=f"parameter group {pg_name} in-sync on {inst_id}")
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    tls = _pg_connect(host_dial, port_dial, password, sslmode="require")
    try:
        own_ssl = _sql_rows(tls, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        assert own_ssl == [(True,)], (
            f"a sslmode=require session must be encrypted per pg_stat_ssl; got {own_ssl!r}")
        assert _sql_rows(tls, "SELECT 1") == [(1,)], "the TLS session must execute SQL"

        # --- negative: plaintext login under force_ssl=1.
        marker = ctx.unique_name("sim2real-plain-")
        outcome = _plaintext_outcome(host_dial, port_dial, password, marker)
        assert outcome == ("refused", _REFUSED_PLAINTEXT), (
            f"with rds.force_ssl=1 a sslmode=disable login must be refused by pg_hba with "
            f"'{_NO_ENC}'; observed {outcome!r}")

        # --- effect absent, read independently from the TLS session.
        stray = _sql_rows(tls, "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
                          (marker,))
        assert stray == [(0,)], (
            f"the refused plaintext attempt must leave no backend behind; pg_stat_activity holds "
            f"{stray!r} sessions named {marker!r}")
    finally:
        tls.close()

    # --- break-then-restore: drop the requirement, the SAME plaintext login is admitted.
    rds.modify_db_parameter_group(DBParameterGroupName=pg_name, Parameters=[{
        "ParameterName": "rds.force_ssl", "ParameterValue": "0", "ApplyMethod": "immediate"}])
    relaxed = _param(rds, pg_name, "rds.force_ssl")
    assert relaxed is not None and relaxed.get("ParameterValue") == "0", (
        f"rds.force_ssl must read back as '0' from {pg_name} after the modify; got {relaxed!r}")

    # rds.force_ssl is NOT an engine-visible GUC on postgres18 (measured: current_setting raises
    # UndefinedObject), so the handshake itself is the convergence signal: poll the plaintext login.
    marker2 = ctx.unique_name("sim2real-plain-")
    admitted = _poll_until(lambda: _plaintext_outcome(host_dial, port_dial, password, marker2),
                           lambda o: o[0] == "admitted", timeout_s=300, interval_s=15,
                           description="a sslmode=disable login admitted once rds.force_ssl=0")
    assert admitted == ("admitted", [(False,)]), (
        f"with rds.force_ssl=0 the plaintext session must be admitted AND unencrypted per "
        f"pg_stat_ssl; observed {admitted!r}")


# AWS-managed ENIs of resources in the VPC are released asynchronously after their delete returns,
# so network deletes wait (bounded) for them and retry DependencyViolation within one shared window.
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
