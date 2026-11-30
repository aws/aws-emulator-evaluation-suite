"""db-proxy-mysql-data-plane-round-trip-pinning-and-iam-auth."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "db-proxy-mysql-data-plane-round-trip-pinning-and-iam-auth"
GROUP = "proxy-data-plane"
SERVICES = ["rds"]

_DB = "sim2realdb"
_TABLE = "sim2real_rows"
_USER_A = "sim2real_a"
_USER_B = "sim2real_b"
_PIN_MARKER = "sim2real-pin-value"
_TAGS = [
    {"Key": "sim2real", "Value": CHECK},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


# ===== generic polling / retry helpers =====
def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(probe, pred, *, timeout_s, interval_s, description, ctx=None):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not observed within {timeout_s:.0f}s; last {last!r}")
        time.sleep(interval_s)


_BUSY_CODES = (
    "DependencyViolation", "DeleteConflict", "InvalidDBInstanceState",
    "InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState", "InvalidDBProxyStateFault",
)


def _await_proxy_gone(rds, name, timeout_s=900.0):
    """Poll DescribeDBProxies every 2 s until the proxy is DBProxyNotFoundFault."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            if not rds.describe_db_proxies(DBProxyName=name)["DBProxies"]:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBProxyNotFoundFault":
                return
            raise
        if time.monotonic() >= deadline:
            raise RuntimeError(f"db proxy {name} still present {timeout_s:.0f}s after DeleteDBProxy")
        time.sleep(2)


def _retry_delete(fn, *not_found, timeout_s=900, interval_s=2, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in not_found:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted, last error {code!r}") from exc
        time.sleep(interval_s)


def _error_code(fn):
    """Call fn(); return its botocore Error (code, message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code"), exc.response.get("Error", {}).get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


# ===== RDS plumbing =====
def _default_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _small_class(rds, engine, version):
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _password():
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(20))


def _placement(ctx, port):
    """A security group admitting only the in-VPC runner on *port* and a DB subnet group over the
    shared network's private subnets; the check never modifies the network."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds proxy data plane",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    # The proxy's own ENIs sit in this same security group; without a self-referencing rule the
    # group admits the runner but not the proxy, and the proxy can never reach its target.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
            "UserIdGroupPairs": [{"GroupId": sg_id, "Description": "sim2real proxy self-reference"}],
        }],
    )
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds proxy",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault",
        what=f"db subnet group {group}"))
    return group, sg_id, net.private_subnet_ids


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    """Fire-and-forget: DeleteDBInstance takes minutes, far past the 60s cleanup budget; AWS
    finishes the deletion after this process exits."""
    try:
        rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                               DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise


def _create_instance(ctx, rds, *, engine, version, password, subnet_group, sg_id):
    inst_id = ctx.unique_name("sim2real-behav-rdspx-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20, StorageType="gp3",
        MasterUsername="s2radmin", MasterUserPassword=password, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    return _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=_budget_s(ctx, 1800), interval_s=2,
        description=f"db instance {inst_id} available", ctx=ctx,
    )


def _create_proxy_prerequisites(ctx, secret_arns):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-pxrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"},
                        "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    policy_name = "sim2real-behav-secrets-access"

    def _cleanup_role():
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_cleanup_role)
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arns},
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
                 "Condition": {"StringEquals": {"kms:ViaService": f"secretsmanager.{ctx.region}.amazonaws.com"}}},
            ],
        }),
    )
    return role_arn


def _create_secret(ctx, sm, username, password):
    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-pxsecret-"),
        SecretString=json.dumps({"username": username, "password": password}),
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=secret["ARN"], ForceDeleteWithoutRecovery=True))
    return secret["ARN"]


def _create_db_proxy_with_retry(rds, *, timeout_s=120, interval_s=2, **kwargs):
    """CreateDBProxy rejects with InvalidParameterValue while the just-created IAM role has not
    yet propagated to be assumable by rds.amazonaws.com; retry within a bounded budget."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return rds.create_db_proxy(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidParameterValue" and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _wait_proxy_available(ctx, rds, name, timeout_s):
    return _poll_until(
        lambda: rds.describe_db_proxies(DBProxyName=name)["DBProxies"][0],
        lambda p: p["Status"] == "available",
        timeout_s=timeout_s, interval_s=2, description=f"db proxy {name} available", ctx=ctx,
    )


def _wait_target_available(ctx, rds, proxy_name, inst_id, timeout_s):
    def probe():
        targets = rds.describe_db_proxy_targets(DBProxyName=proxy_name)["Targets"]
        matches = [t for t in targets if t.get("RdsResourceId") == inst_id]
        assert matches, f"registered target {inst_id!r} missing from DescribeDBProxyTargets"
        return matches[0]["TargetHealth"]

    return _poll_until(probe, lambda h: h.get("State") == "AVAILABLE", timeout_s=timeout_s,
                       interval_s=2, description=f"db proxy target {inst_id} AVAILABLE", ctx=ctx)


def _delete_proxy_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent.

    CreateDBProxy's own log group outlives DeleteDBProxy, the same way a Lambda's does: raises if
    it is still reappearing when ``budget_s`` runs out, rather than pretend it converged."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _proxy_resource_id(proxy_arn):
    """The ``prx-...`` resource id RDS Proxy IAM auth policies key on, parsed from the proxy ARN."""
    return proxy_arn.rsplit(":", 1)[-1]


# ===== MySQL wire protocol =====
def _my_connect(host, port, user, password, *, db=_DB, plaintext=False, autocommit=True):
    import pymysql

    kwargs = {"ssl_disabled": True} if plaintext else {}
    return pymysql.connect(host=host, port=port, user=user, password=password, database=db,
                           connect_timeout=20, autocommit=autocommit, **kwargs)


def _my_first(host, port, user, password, *, db=_DB, timeout_s=180.0):
    """The first login after the proxy/instance report available, retried only while the server
    is not yet answering; a refusal the server itself sent fails at once."""
    import pymysql

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _my_connect(host, port, user, password, db=db)
        except pymysql.err.OperationalError as exc:
            if exc.args and exc.args[0] in (1045, 1049) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []


def _my_refusal(connect):
    """``(errno, message)`` from the MySQL ERR packet a refused login/session receives; an
    unexpected admission raises, naming the session it opened."""
    import pymysql

    try:
        conn = connect()
    except pymysql.err.OperationalError as exc:
        return exc.args[0], exc.args[1]
    try:
        who = _rows(conn, "SELECT current_user()")
    finally:
        conn.close()
    raise AssertionError(f"expected the connection to be refused, but it was admitted: {who!r}")


def _client_ip(host, port):
    """The local address the kernel picks to reach (host, port): what the proxy observes as the
    connecting client, without opening a real connection."""
    import socket

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((host, port))
        return probe.getsockname()[0]
    finally:
        probe.close()


def _token_for(ctx, host, port, user):
    return ctx.client("rds").generate_db_auth_token(DBHostname=host, Port=int(port),
                                                    DBUsername=user, Region=ctx.region)


# ===== the check =====
@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A row written through a DB proxy is readable directly, and a user variable set through
    the proxy survives a later statement on the same session (pinning). An IAM token minted for
    one proxy DBUser is refused for another with MySQL's 1045; plaintext is refused once RequireTLS is set.
    """
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    engine = "mysql"
    version = _default_version(rds, engine)
    admin_password = _password()
    password_a = _password()
    password_b = _password()
    subnet_group, sg_id, subnet_ids = _placement(ctx, 3306)

    secret_a = _create_secret(ctx, sm, _USER_A, password_a)
    secret_b = _create_secret(ctx, sm, _USER_B, password_b)
    role_arn = _create_proxy_prerequisites(ctx, [secret_a, secret_b])

    inst = _create_instance(ctx, rds, engine=engine, version=version, password=admin_password,
                            subnet_group=subnet_group, sg_id=sg_id)
    inst_id = inst["DBInstanceIdentifier"]
    address, port = inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"])
    direct_host, direct_port = ctx.endpoint_host(address, port)

    proxy_name = ctx.unique_name("sim2real-behav-rdspx-")
    # Registered before the create, so the proxy's own log group is deleted after DeleteDBProxy:
    # that delete does not remove it, and a buffered write can recreate it just afterward.
    ctx.on_cleanup(lambda: _delete_proxy_log_group(ctx.client("logs"), f"/aws/rds/proxy/{proxy_name}"))
    created = _create_db_proxy_with_retry(
        rds,
        DBProxyName=proxy_name,
        EngineFamily="MYSQL",
        Auth=[
            {"AuthScheme": "SECRETS", "SecretArn": secret_a, "IAMAuth": "REQUIRED"},
            {"AuthScheme": "SECRETS", "SecretArn": secret_b, "IAMAuth": "REQUIRED"},
        ],
        RoleArn=role_arn,
        VpcSubnetIds=subnet_ids,
        VpcSecurityGroupIds=[sg_id],
        RequireTLS=True,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: (_retry_delete(lambda: rds.delete_db_proxy(DBProxyName=proxy_name),
                                          "DBProxyNotFoundFault", what=f"db proxy {proxy_name}"),
                            _await_proxy_gone(rds, proxy_name)))
    proxy = _wait_proxy_available(ctx, rds, proxy_name, timeout_s=_budget_s(ctx, 900))
    proxy_host, proxy_port = ctx.endpoint_host(proxy["Endpoint"], port)
    # An IAM token is signed for the endpoint the proxy publishes, whatever address is dialed.
    proxy_dns = proxy["Endpoint"]
    resource_id = _proxy_resource_id(created["DBProxy"]["DBProxyArn"])
    assert resource_id.startswith("prx-"), (
        f"DBProxyArn {created['DBProxy']['DBProxyArn']!r} does not carry a prx- resource id"
    )

    rds.register_db_proxy_targets(DBProxyName=proxy_name, DBInstanceIdentifiers=[inst_id])
    _wait_target_available(ctx, rds, proxy_name, inst_id, timeout_s=_budget_s(ctx, 2100))

    # Admin setup: the application users and table live inside the instance the teardown deletes.
    admin = _my_first(direct_host, direct_port, "s2radmin", admin_password, db=None)
    try:
        _rows(admin, f"CREATE DATABASE IF NOT EXISTS {_DB}")
        for user, password in ((_USER_A, password_a), (_USER_B, password_b)):
            _rows(admin, f"CREATE USER '{user}'@'%' IDENTIFIED BY '{password}'")
            _rows(admin, f"GRANT ALL PRIVILEGES ON {_DB}.* TO '{user}'@'%'")
        _rows(admin, "FLUSH PRIVILEGES")
        _rows(admin, f"CREATE TABLE {_DB}.{_TABLE} (id INT PRIMARY KEY, label VARCHAR(64))")
    finally:
        admin.close()

    def _token_login(user, timeout_s=420.0):
        """A fresh IAM auth token per attempt inside a bounded retry: rds-db:connect authorization
        can lag briefly after CreateDBProxy, and a stale token retried is a different failure."""
        import pymysql

        deadline = time.monotonic() + _budget_s(ctx, timeout_s)
        last = None
        while True:
            try:
                return _my_connect(proxy_host, proxy_port, user, _token_for(ctx, proxy_dns, port, user))
            except pymysql.err.OperationalError as exc:
                last = exc
                if time.monotonic() >= deadline:
                    if _budget_spent(ctx):
                        raise TimeoutError(f"login as {user!r}: the run budget ended first; not graded") from last
                    raise AssertionError(
                        f"a token minted for {user!r} never authenticated through the proxy "
                        f"within {timeout_s:.0f}s: {last!r}") from last
                time.sleep(2)

    # --- (1) round trip: a row written through the proxy is visible to a direct session.
    proxy_conn = _token_login(_USER_A)
    try:
        _rows(proxy_conn, f"INSERT INTO {_DB}.{_TABLE} (id, label) VALUES (1, 'via-proxy')")
        direct = _my_connect(direct_host, direct_port, _USER_A, password_a)
        try:
            seen = _rows(direct, f"SELECT id, label FROM {_DB}.{_TABLE} WHERE id = 1")
            assert seen == ((1, "via-proxy"),), (
                f"a row inserted through the proxy must be visible to a direct session; "
                f"direct session saw {seen!r}"
            )
        finally:
            direct.close()

        # --- (3) session pinning: a user variable set through the proxy survives later statements
        # on the same client session (the observable effect of pinning), not the CloudWatch metric.
        _rows(proxy_conn, "SELECT 1")
        _rows(proxy_conn, f"SET @sim2real_pin := '{_PIN_MARKER}'")
        _rows(proxy_conn, "SELECT 2")
        _rows(proxy_conn, f"UPDATE {_DB}.{_TABLE} SET label = 'via-proxy-2' WHERE id = 1")
        pinned = _rows(proxy_conn, "SELECT @sim2real_pin")
        assert pinned == ((_PIN_MARKER,),), (
            f"a user variable set earlier on the same proxy session must survive later statements; "
            f"got {pinned!r}"
        )
    finally:
        proxy_conn.close()

    # --- (2) IAM auth: each user's own token connects (positive control, both roles).
    for user in (_USER_A, _USER_B):
        session = _token_login(user)
        try:
            who = _rows(session, "SELECT current_user()")
            assert who[0][0].startswith(f"{user}@"), (
                f"a token minted for {user!r} must authenticate as {user!r}; engine reports {who!r}"
            )
        finally:
            session.close()

    # --- (2) break exactly one thing: A's token used to connect as B must be refused with 1045.
    token_a = _token_for(ctx, proxy_dns, port, _USER_A)
    errno, message = _my_refusal(lambda: _my_connect(proxy_host, proxy_port, _USER_B, token_a))
    client_ip = _client_ip(proxy_host, proxy_port)
    expected_message = f"Access denied for user '{_USER_B}'@'{client_ip}' (using password: NO)"
    assert errno == 1045, f"a token minted for {_USER_A!r} used to connect as {_USER_B!r} must be refused with 1045, got {errno!r} ({message!r})"
    assert message == expected_message, (
        f"a token minted for {_USER_A!r} used to connect as {_USER_B!r} must be refused with "
        f"{expected_message!r}; got {message!r}"
    )

    # restore: the identical login with A's own fresh token still succeeds after the refusal.
    restored = _token_login(_USER_A)
    try:
        who = _rows(restored, "SELECT current_user()")
        assert who[0][0].startswith(f"{_USER_A}@"), (
            f"after the refusal, a correctly minted token for {_USER_A!r} must still authenticate "
            f"as {_USER_A!r}; engine reports {who!r}"
        )
    finally:
        restored.close()

    # --- (4) RequireTLS: a plaintext connection using a VALID token is refused.
    valid_token = _token_for(ctx, proxy_dns, port, _USER_A)
    tls_errno, tls_message = _my_refusal(
        lambda: _my_connect(proxy_host, proxy_port, _USER_A, valid_token, plaintext=True)
    )
    assert tls_errno == 3159, (
        f"a plaintext connection to a RequireTLS proxy must be refused with 3159, got {tls_errno!r} "
        f"({tls_message!r})"
    )
    assert tls_message == "This RDS Proxy requires TLS connections", (
        f"a plaintext connection to a RequireTLS proxy must be refused with "
        f"'This RDS Proxy requires TLS connections'; got {tls_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
