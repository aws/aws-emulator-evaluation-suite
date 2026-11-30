"""iam-db-auth-token-minted-for-another-user-is-refused."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-db-auth-token-minted-for-another-user-is-refused"
GROUP = "iam-authentication"
SERVICES = ["rds"]

_DB = "simparitydb"
_ADMIN = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_ROLE_A = "sim2real_iam_a"
_ROLE_B = "sim2real_iam_b"
#: Classified refusal reasons. One token per reason so the assertions compare single values rather
#: than matching a family — an alternation would let "refused for some other cause" pass. psycopg
#: exposes no SQLSTATE for a connection-time refusal, so the server's FATAL text is classified.
_PG_AUTH_FAILED = "password authentication failed"
_PG_PAM = "PAM authentication failed"
_REFUSED_AUTH = "iam_token_rejected"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "iam-db-auth-token-binding"},
]
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# ===== helpers =====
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
                f"{description} was not observed within {timeout_s:.0f}s; last saw {last!r}"
            )
        time.sleep(interval_s)


#: Codes AWS answers while a dependency of the resource is still being released.
_BUSY_CODES = (
    "DependencyViolation", "DeleteConflict", "InvalidDBInstanceState",
    "InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete something: done on its not-found codes, retried while a dependency still holds it
    (_BUSY_CODES) to the deadline, and every other error raised."""
    deadline = time.monotonic() + timeout_s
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
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted, last error {code!r}") from exc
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
        Description="sim2real RDS IAM-auth connectivity",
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
        DBSubnetGroupDescription="sim2real RDS IAM-auth subnets",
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
        interval_s=2,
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


def _pg_connect(host, port, dbname, user, password, *, sslmode="require"):
    """Open a real postgres connection with an explicit user/password pair."""
    import psycopg
    conn = psycopg.connect(
        host=host,
        port=int(port),
        user=user,
        password=password,
        dbname=dbname,
        sslmode=sslmode,
        connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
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


def _refusal_reason(exc):
    """Classify why the engine refused the login as one exact token; unrecognised text is returned
    verbatim so the failure names what happened.
    """
    text = str(exc)
    if _PG_AUTH_FAILED in text or _PG_PAM in text:
        return _REFUSED_AUTH
    return f"refused for another reason: {text!r}"


def _login_refusal(host, port, dbname, user, password):
    """Attempt a login that must fail and return the classified reason; a success raises."""
    try:
        conn = _pg_connect(host, port, dbname, user, password)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — this refusal IS the subject of the check
        return _refusal_reason(exc)
    try:
        who = _sql_rows(conn, "SELECT current_user")
    finally:
        conn.close()
    raise AssertionError(
        f"real AWS refuses this login, but it SUCCEEDED as {who!r} — a token minted for a "
        f"different DBUser was accepted for {user!r}"
    )


def _token_for(ctx, host, port, user):
    """A fresh SigV4 IAM auth token for (host, port, user), signed with the target's credentials."""
    return ctx.client("rds").generate_db_auth_token(
        DBHostname=host, Port=int(port), DBUsername=user, Region=ctx.region
    )


def _tamper(token):
    """Alter exactly one character of the token's X-Amz-Signature; the result can never be valid."""
    marker = "X-Amz-Signature="
    at = token.find(marker)
    assert at != -1, (
        f"generate_db_auth_token must produce a presigned URL carrying {marker!r}; got "
        f"{token[:120]!r}..."
    )
    cut = at + len(marker)
    original = token[cut]
    replacement = "0" if original != "0" else "1"
    return token[:cut] + replacement + token[cut + 1 :], original
# ===== end helpers =====


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """An IAM auth token minted for one DBUser is refused for another, as is one with an altered
    signature byte, while each role's own token logs in, so the refusal is a binding check.
    """
    rds = ctx.client("rds")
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
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        EnableIAMDatabaseAuthentication=True,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=_budget_s(ctx, 1800),
        interval_s=2,
        description=f"db instance {inst_id} reaching 'available' with IAM auth enabled",
        ctx=ctx,
    )
    assert inst.get("IAMDatabaseAuthenticationEnabled") is True, (
        f"expected IAMDatabaseAuthenticationEnabled True on {inst_id}; DescribeDBInstances reports "
        f"{inst.get('IAMDatabaseAuthenticationEnabled')!r}"
    )
    resource_id = inst.get("DbiResourceId")
    assert resource_id, (
        f"DescribeDBInstances must report a DbiResourceId for {inst_id} — it is what the "
        f"rds-db:connect resource the token authorises is built from; got {inst!r}"
    )
    endpoint = inst.get("Endpoint") or {}
    address, port = endpoint.get("Address"), endpoint.get("Port")
    assert address and port, (
        f"{_DATAPLANE_MARKER}: instance {inst_id} is 'available' but reports no endpoint "
        f"address/port: {endpoint!r}"
    )
    address_dial, port_dial = ctx.endpoint_host(address, int(port))

    admin_conn = None
    try:
        try:
            admin_conn = _pg_connect(address_dial, port_dial, _DB, _ADMIN, _PASS)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — no admin session means no data plane to grade
            raise AssertionError(
                f"{_DATAPLANE_MARKER}: could not open the admin postgres session at "
                f"{address_dial}:{port_dial}: {exc!r}"
            ) from exc
        for role in (_ROLE_A, _ROLE_B):
            _sql_rows(admin_conn, f'CREATE ROLE "{role}" WITH LOGIN')
            _sql_rows(admin_conn, f'GRANT rds_iam TO "{role}"')
            _sql_rows(admin_conn, f'GRANT CONNECT ON DATABASE "{_DB}" TO "{role}"')
        granted = _sql_rows(
            admin_conn,
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s) ORDER BY rolname",
            ([_ROLE_A, _ROLE_B],),
        )
        assert granted == [(_ROLE_A,), (_ROLE_B,)], (
            f"both IAM roles must exist in the engine before tokens are minted for them: expected "
            f"[({_ROLE_A!r},), ({_ROLE_B!r},)], engine reported {granted!r}"
        )

        # --- positive control, for BOTH roles. Fresh token per attempt inside a bounded retry:
        # rds-db:connect authorization propagates, and a stale token retried is a different failure.
        def _login_with_own_token(role):
            budget_s = _budget_s(ctx, 420)
            deadline = time.monotonic() + budget_s
            last = None
            while True:
                try:
                    return _pg_connect(
                        address_dial, port_dial, _DB, role, _token_for(ctx, address, port, role)
                    )
                except ImportError:
                    raise
                except Exception as exc:  # noqa: BLE001 — auth propagation, retried under deadline
                    last = exc
                    if time.monotonic() >= deadline:
                        if _budget_spent(ctx):
                            raise TimeoutError(
                                f"login with {role!r}'s own token: the run budget ended first; not graded"
                            ) from last
                        raise AssertionError(
                            f"{_DATAPLANE_MARKER}: the positive control failed — a token minted for "
                            f"{role!r} never authenticated within {budget_s:.0f}s, so a later refusal would "
                            f"prove nothing about the DBUser binding: {last!r}"
                        ) from last
                    time.sleep(2)

        for role in (_ROLE_A, _ROLE_B):
            session = _login_with_own_token(role)
            try:
                who = _sql_rows(session, "SELECT current_user")
                assert who == [(role,)], (
                    f"a token minted for {role!r} must authenticate AS {role!r}: engine reports "
                    f"current_user {who!r}"
                )
            finally:
                session.close()

        # --- break exactly one thing: use A's token while connecting as B.
        token_a = _token_for(ctx, address, port, _ROLE_A)
        reason = _login_refusal(address_dial, port_dial, _DB, _ROLE_B, token_a)
        assert reason == _REFUSED_AUTH, (
            f"a token minted for DBUser {_ROLE_A!r} must be refused when the connection asks to be "
            f"{_ROLE_B!r} — the token's DBUser binding is the whole point of it — but the engine "
            f"{reason}"
        )

        # Effect absent, read independently from the admin session: no session for the role that
        # was refused. The engine drops B's closed control session asynchronously, so read until
        # it is gone, within a short bound.
        stray_deadline = time.monotonic() + _budget_s(ctx, 15)
        while True:
            stray = _sql_rows(
                admin_conn,
                "SELECT count(*) FROM pg_stat_activity WHERE usename = %s",
                (_ROLE_B,),
            )
            if stray == [(0,)] or time.monotonic() >= stray_deadline:
                break
            time.sleep(1)
        if stray != [(0,)] and _budget_spent(ctx):
            raise TimeoutError(f"{_ROLE_B!r} sessions gone: the run budget ended first; not graded")
        assert stray == [(0,)], (
            f"the refused login must leave no session behind: pg_stat_activity reports {stray!r} "
            f"sessions for {_ROLE_B!r}"
        )

        # --- always-invalid-input negative: one altered signature byte.
        tampered, original_char = _tamper(_token_for(ctx, address, port, _ROLE_A))
        tampered_reason = _login_refusal(address_dial, port_dial, _DB, _ROLE_A, tampered)
        assert tampered_reason == _REFUSED_AUTH, (
            f"a token whose X-Amz-Signature had its first character changed from "
            f"{original_char!r} must be refused; the engine {tampered_reason}"
        )

        # --- restore: the identical login with A's OWN fresh token succeeds again.
        restored = _login_with_own_token(_ROLE_A)
        try:
            who = _sql_rows(restored, "SELECT current_user")
            assert who == [(_ROLE_A,)], (
                f"after the two refusals, a correctly minted token for {_ROLE_A!r} must still "
                f"authenticate as {_ROLE_A!r}; engine reports {who!r}"
            )
        finally:
            restored.close()
    finally:
        if admin_conn is not None:
            try:
                admin_conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the ENIs to
# go, retry DependencyViolation inside the same window, and raise naming the ENIs still attached.
# The window is shared by all of one check's network deletes and fits an 1800s cleanup budget.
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
