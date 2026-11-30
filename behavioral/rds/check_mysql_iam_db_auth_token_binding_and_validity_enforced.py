"""mysql-iam-db-auth-token-binding-and-validity-enforced."""

from __future__ import annotations

import datetime
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-iam-db-auth-token-binding-and-validity-enforced"
GROUP = "iam-authentication"
SERVICES = ['rds']

_ADMIN = "sim2real"
_DB = "connsem"
_ROLE_A = "sim2real_iam_a"
_ROLE_B = "sim2real_iam_b"
_EXPIRES_S = 900
_TAGS = [
    {"Key": "sim2real", "Value": "mysql-iam-db-auth-token-binding-and-validity-enforced"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """probe() until pred(value); RAISE at the deadline naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _retrying_delete(undo, *not_found, timeout_s=900.0, what=""):
    """undo() until it succeeds or answers a not-found code; a dependency still held is retried
    to the deadline and then RAISED, every other error raises at once (a failed delete raises)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code not in _RETRYABLE or time.monotonic() >= deadline:
                raise
        time.sleep(2)


_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


def _password():
    """A fresh random admin password per run: letters and digits only (RDS refuses / @ \" ')."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(25))


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retrying_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                       DeleteAutomatedBackups=True),
        "DBInstanceNotFound", timeout_s=1200.0, what=f"db instance {inst_id}")
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} gone")


def _default_version(rds, engine):
    """The region's default engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _small_class(rds, engine, version):
    """The smallest burstable class orderable for this engine version."""
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _placement(ctx, port):
    """A security group admitting only the shared network's in-VPC runner on ``port`` and a DB
    subnet group over the shared network's private subnets; the check never modifies the network."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds connection",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault",
        what=f"db subnet group {group}"))
    return group, sg_id


def _create_instance(ctx, rds, *, engine, version, password, subnet_group, sg_id, **extra):
    """A single-AZ, no-backup instance with no public address; teardown registered before any
    assertion; returns the instance once DescribeDBInstances reports it available."""
    inst_id = ctx.unique_name("sim2real-behav-iam-")
    kwargs = dict(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20,
        MasterUsername=_ADMIN, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
        EnableIAMDatabaseAuthentication=True,
    )
    if password is not None:
        kwargs["MasterUserPassword"] = password
    kwargs.update(extra)
    rds.create_db_instance(**kwargs)
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(lambda: _instance(rds, inst_id),
                       lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                       timeout_s=1800, interval_s=2, description=f"db instance {inst_id} available")
    return inst


def _my(host, port, password, *, user, database=_DB):
    import pymysql

    return pymysql.connect(host=host, port=port, user=user, password=password,
                           database=database, connect_timeout=20, autocommit=True,
                           ssl={"check_hostname": False, "verify_mode": "none"})


def _my_first(host, port, password, *, user, database=_DB):
    """The first login after 'available', retried only while the listener is not yet answering
    (a socket-level error, no MySQL error code); a refusal the server sent fails at once."""
    import pymysql

    deadline = time.monotonic() + 180
    while True:
        try:
            return _my(host, port, password, user=user, database=database)
        except pymysql.err.OperationalError as exc:
            if (exc.args and exc.args[0] != 2003) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _my_refusal(connect):
    """``(error number, message)`` of a login the server refused. An unexpected admission
    raises, naming the session it opened."""
    import pymysql

    try:
        conn = connect()
    except pymysql.err.MySQLError as exc:
        return tuple(exc.args[:2])
    try:
        own = _rows(conn, "SELECT CURRENT_USER()")
    finally:
        conn.close()
    raise AssertionError(f"expected the login to be refused, but it was admitted: {own!r}")


def _login_with_own_token(ctx, host_dial, port_dial, host, port, role, *, budget_s=420):
    """A fresh generate_db_auth_token per attempt, bounded: rds-db:connect propagates after grant."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        token = ctx.client("rds").generate_db_auth_token(
            DBHostname=host, Port=int(port), DBUsername=role, Region=ctx.region)
        try:
            return _my(host_dial, port_dial, token, user=role)
        except Exception as exc:  # noqa: BLE001 — rds-db:connect propagation, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"a token minted for {role!r} never authenticated within {budget_s}s: "
                    f"{last!r}") from last
            time.sleep(2)


def _tamper(token):
    """Alter exactly one character of the token's X-Amz-Signature; the result can never be valid."""
    marker = "X-Amz-Signature="
    at = token.find(marker)
    assert at != -1, (
        f"generate_db_auth_token must produce a presigned URL carrying {marker!r}; got "
        f"{token[:120]!r}...")
    cut = at + len(marker)
    original = token[cut]
    replacement = "0" if original != "0" else "1"
    return token[:cut] + replacement + token[cut + 1:], original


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

    creds = ctx.client("rds")._request_signer._credentials.get_frozen_credentials()
    request_dict = {"url_path": "/", "query_string": "", "headers": {},
                    "body": {"Action": "connect", "DBUser": user}, "method": "GET"}
    prepare_request_dict(request_dict, f"https://{host}:{port}")
    request = create_request_object(request_dict)
    _DatedQueryAuth(creds, "rds-db", ctx.region, expires=_EXPIRES_S).add_auth(request)
    request.prepare()
    return request.url[len("https://"):]


def _expect_refused(number_message, role, why):
    """A refusal must be exactly 1045 'Access denied for user <role>@<client> (using password:
    YES)', naming the client host the server saw."""
    number, message = number_message
    prefix = f"Access denied for user '{role}'@'"
    client = message[len(prefix):].split("'", 1)[0] if message.startswith(prefix) else ""
    assert (number, message) == (1045, f"{prefix}{client}' (using password: YES)"), (
        f"{why} must be refused with 1045 Access denied naming {role!r}; got "
        f"{(number, message)!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A MySQL IAM auth token for the AWSAuthenticationPlugin user logs in as that exact user; a
    token minted for another user, one signed outside its validity window, and one with an
    altered signature are each refused with the exact 1045 Access denied message.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html
    """
    rds = ctx.client("rds")
    version, _family = _default_version(rds, "mysql")
    password = _password()
    subnet_group, sg_id = _placement(ctx, 3306)
    inst = _create_instance(ctx, rds, engine="mysql", version=version, password=password,
                            subnet_group=subnet_group, sg_id=sg_id)
    assert inst["IAMDatabaseAuthenticationEnabled"] is True, (
        f"IAMDatabaseAuthenticationEnabled must be True; got "
        f"{inst['IAMDatabaseAuthenticationEnabled']!r}")
    address = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(address, int(port))

    admin = _my_first(host_dial, port_dial, password, user=_ADMIN)
    try:
        for role in (_ROLE_A, _ROLE_B):
            admin.query(
                f"CREATE USER '{role}'@'%' IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'")
            admin.query(f"GRANT SELECT ON `{_DB}`.* TO '{role}'@'%'")
        plugins = _rows(admin, "SELECT user, plugin FROM mysql.user WHERE user IN (%s, %s) "
                               "ORDER BY user", (_ROLE_A, _ROLE_B))
        assert plugins == [(_ROLE_A, "AWSAuthenticationPlugin"), (_ROLE_B, "AWSAuthenticationPlugin")], (
            f"both IAM users must carry the AWSAuthenticationPlugin before a token is minted "
            f"for them; mysql.user reports {plugins!r}")

        # --- positive control, for BOTH roles: the token logs in as the exact user it names.
        for role in (_ROLE_A, _ROLE_B):
            session = _login_with_own_token(ctx, host_dial, port_dial, address, port, role)
            try:
                who = _rows(session, "SELECT CURRENT_USER()")
                assert who == [(f"{role}@%",)], (
                    f"a token minted for {role!r} must authenticate as exactly {role!r}; "
                    f"engine reports CURRENT_USER() {who!r}")
            finally:
                session.close()

        # --- negative 1: A's token used to connect as B.
        token_a = rds.generate_db_auth_token(
            DBHostname=address, Port=int(port), DBUsername=_ROLE_A, Region=ctx.region)
        got = _my_refusal(lambda: _my(host_dial, port_dial, token_a, user=_ROLE_B))
        _expect_refused(got, _ROLE_B,
                        f"a token minted for {_ROLE_A!r} used to connect as {_ROLE_B!r}")

        # --- negative 2: signed 30 minutes ago, 15 minutes past its own expiry window.
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        stale = _dated_token(ctx, address, port, _ROLE_A, now - datetime.timedelta(seconds=1800))
        got = _my_refusal(lambda: _my(host_dial, port_dial, stale, user=_ROLE_A))
        _expect_refused(got, _ROLE_A, "a token 15 minutes past its own expiry")

        # --- negative 3: a token with one altered signature byte.
        tampered, original_char = _tamper(
            rds.generate_db_auth_token(
                DBHostname=address, Port=int(port), DBUsername=_ROLE_A, Region=ctx.region))
        got = _my_refusal(lambda: _my(host_dial, port_dial, tampered, user=_ROLE_A))
        _expect_refused(got, _ROLE_A,
                        f"a token with its signature byte changed from {original_char!r}")

        # --- restore: a correctly minted, fresh token for A still logs in.
        restored = _login_with_own_token(ctx, host_dial, port_dial, address, port, _ROLE_A)
        try:
            who = _rows(restored, "SELECT CURRENT_USER()")
            assert who == [(f"{_ROLE_A}@%",)], (
                f"after the three refusals, a correctly minted token for {_ROLE_A!r} must still "
                f"authenticate as {_ROLE_A!r}; engine reports {who!r}")
        finally:
            restored.close()
    finally:
        admin.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
