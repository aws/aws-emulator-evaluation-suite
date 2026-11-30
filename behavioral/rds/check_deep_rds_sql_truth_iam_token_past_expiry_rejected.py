"""deep-rds-sql-truth-iam-token-past-expiry-rejected."""

from __future__ import annotations

import datetime
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-rds-sql-truth-iam-token-past-expiry-rejected"
GROUP = "iam-authentication"
SERVICES = ["rds"]

_DB = "sqltruth"
_ADMIN = "sim2real"
_IAM_ROLE = "sim2real_iam_expiry"
_PORT = 5432
_EXPIRES_S = 900
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deep-rds-sql-truth-iam-expiry"},
]
#: psycopg exposes no SQLSTATE for a connection-time refusal, so the FATAL text is classified
#: once into one token and compared as a single value.
_PAM = "PAM authentication failed"
_REFUSED_AUTH = "iam_token_refused_by_pam"

def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); raise AssertionError on the deadline."""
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
    """A fresh random admin password per run, so it is never a constant.
    Letters and digits only: RDS rejects / @ " and space."""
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


def _pg_connect(host, port, user, password, *, application_name="sim2real"):
    import psycopg

    conn = psycopg.connect(host=host, port=int(port), user=user, password=password, dbname=_DB,
                            sslmode="require", connect_timeout=30,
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


def _dated_token(ctx, host, port, user, signed_at):
    """An IAM auth token built as botocore's generate_db_auth_token builds it, but with the SigV4
    timestamp set to `signed_at`, so X-Amz-Date is the only variable between logins."""
    from botocore.auth import SIGV4_TIMESTAMP, SigV4QueryAuth
    from botocore.awsrequest import create_request_object, prepare_request_dict

    class _DatedQueryAuth(SigV4QueryAuth):
        def add_auth(self, request):
            request.context["timestamp"] = signed_at.strftime(SIGV4_TIMESTAMP)
            self._modify_request_before_signing(request)
            canonical = self.canonical_request(request)
            sts = self.string_to_sign(request, canonical)
            self._inject_signature_to_request(request, self.signature(sts, request))

    # The target client's own credentials, never the ambient chain.
    creds = ctx.client("rds")._request_signer._credentials.get_frozen_credentials()
    request_dict = {"url_path": "/", "query_string": "", "headers": {},
                    "body": {"Action": "connect", "DBUser": user}, "method": "GET"}
    prepare_request_dict(request_dict, f"https://{host}:{port}")
    request = create_request_object(request_dict)
    _DatedQueryAuth(creds, "rds-db", ctx.region, expires=_EXPIRES_S).add_auth(request)
    request.prepare()
    return request.url[len("https://"):]


def _login(host, port, token, marker):
    """('admitted', current_user rows) or ('refused', classified reason)."""
    try:
        conn = _pg_connect(host, port, _IAM_ROLE, token, application_name=marker)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — the refusal IS the subject of the check
        text = str(exc)
        return ("refused", _REFUSED_AUTH if _PAM in text else f"other: {text!r}")
    try:
        return ("admitted", _sql_rows(conn, "SELECT current_user"))
    finally:
        conn.close()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """IAM DB auth enforces token validity at the engine: tokens dated now and 5 min ago log in, one
    dated 30 min ago (X-Amz-Expires=900) gets the PAM FATAL and no session, a fresh one still works.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html"""
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    inst_id = ctx.unique_name("sim2real-behav-iam-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_ADMIN,
        MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, PubliclyAccessible=False,
        DeletionProtection=False, EnableIAMDatabaseAuthentication=True, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1500, interval_s=20, description=f"db instance {inst_id} reaching 'available'")
    assert inst.get("IAMDatabaseAuthenticationEnabled") is True, (
        f"IAMDatabaseAuthenticationEnabled must be True on {inst_id}; got "
        f"{inst.get('IAMDatabaseAuthenticationEnabled')!r}")
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    admin_conn = _pg_connect(host_dial, port_dial, _ADMIN, password)
    try:
        _sql_rows(admin_conn, f'CREATE ROLE "{_IAM_ROLE}" WITH LOGIN')
        _sql_rows(admin_conn, f'GRANT rds_iam TO "{_IAM_ROLE}"')
        _sql_rows(admin_conn, f'GRANT CONNECT ON DATABASE "{_DB}" TO "{_IAM_ROLE}"')
        member = _sql_rows(admin_conn, (
            "SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member "
            "JOIN pg_roles g ON g.oid = m.roleid WHERE g.rolname = 'rds_iam' AND r.rolname = %s"),
            (_IAM_ROLE,))
        assert member == [(_IAM_ROLE,)], (
            f"{_IAM_ROLE!r} must be a member of rds_iam before any token is presented; "
            f"pg_auth_members reports {member!r}")

        # Library positive control; bounded retry because rds-db:connect authorisation
        # propagates after create.
        deadline = time.monotonic() + 420
        while True:
            token = ctx.client("rds").generate_db_auth_token(
                DBHostname=host, Port=int(port), DBUsername=_IAM_ROLE, Region=ctx.region)
            first = _login(host_dial, port_dial, token, "sim2real-lib")
            if first[0] == "admitted" or time.monotonic() >= deadline:
                break
            time.sleep(2)
        assert first == ("admitted", [(_IAM_ROLE,)]), (
            f"a fresh generate_db_auth_token token must log in as {_IAM_ROLE!r}; observed {first!r}")

        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        for label, age_s in (("now", 0), ("5 minutes ago", 300)):
            tok = _dated_token(ctx, host, port, _IAM_ROLE, now - datetime.timedelta(seconds=age_s))
            got = _login(host_dial, port_dial, tok, f"sim2real-dated-{age_s}")
            assert got == ("admitted", [(_IAM_ROLE,)]), (
                f"a token dated {label} with X-Amz-Expires={_EXPIRES_S} is inside its window and "
                f"must log in as {_IAM_ROLE!r}; observed {got!r}")

        # Dated 30 minutes ago: expired 15 minutes ago.
        stale = _dated_token(ctx, host, port, _IAM_ROLE, now - datetime.timedelta(seconds=1800))
        marker = ctx.unique_name("sim2real-stale-")
        refused = _login(host_dial, port_dial, stale, marker)
        assert refused == ("refused", _REFUSED_AUTH), (
            f"a token whose X-Amz-Date+X-Amz-Expires lies 15 minutes in the past must be refused "
            f"with '{_PAM}'; observed {refused!r}")

        stray = _sql_rows(admin_conn,
                          "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
                          (marker,))
        assert stray == [(0,)], (
            f"the refused stale-token login must leave no backend; pg_stat_activity holds "
            f"{stray!r} sessions named {marker!r}")
    finally:
        admin_conn.close()

    fresh = ctx.client("rds").generate_db_auth_token(
        DBHostname=host, Port=int(port), DBUsername=_IAM_ROLE, Region=ctx.region)
    again = _login(host_dial, port_dial, fresh, "sim2real-restore")
    assert again == ("admitted", [(_IAM_ROLE,)]), (
        f"after the stale-token refusal a fresh token must still log in as {_IAM_ROLE!r}; "
        f"observed {again!r}")


# AWS-managed ENIs of resources in the VPC are released asynchronously after their delete
# returns, so subnet/SG/VPC deletes first wait (bounded, shared per check) for those ENIs to go and
# retry DependencyViolation, then fail naming the ENIs still attached. Teardown-only.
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
