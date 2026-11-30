"""proxy-require-tls-rejects-plaintext-login."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proxy-require-tls-rejects-plaintext-login"
GROUP = "proxy"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_TAGS = [
    {"Key": "sim2real", "Value": "proxy-require-tls-rejects-plaintext-login"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _retrying_delete(undo, *not_found, timeout_s=900.0):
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
              "InvalidDBProxyStateFault")


def _password():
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
        "DBInstanceNotFound", timeout_s=1200.0)
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} gone")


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


def _placement(ctx, port):
    """A security group admitting the runner and the group's own members on ``port``, and a DB
    subnet group over the shared network's private subnets."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds proxy check",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        ctx.private_ingress(port),
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
         "UserIdGroupPairs": [{"GroupId": sg_id, "Description": "sim2real proxy-to-instance"}]},
    ])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"))
    return group, sg_id, net.private_subnet_ids


def _ensure_rds_service_linked_role(iam):
    """Adopt AWSServiceRoleForRDS, an account-level singleton CreateDBProxy needs; create it only
    when absent, since a fresh account may never have needed it before."""
    try:
        iam.get_role(RoleName="AWSServiceRoleForRDS")
        return
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise
    iam.create_service_linked_role(AWSServiceName="rds.amazonaws.com")


def _create_proxy_role_and_secret(ctx, password):
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-proxysecret-"),
        SecretString=json.dumps({"username": _ADMIN, "password": password}),
        Tags=_TAGS,
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True))

    role_name = ctx.unique_name("sim2real-behav-proxyrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"},
                        "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_name = "sim2real-behav-secrets-access"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
                 "Condition": {"StringEquals": {
                     "kms:ViaService": f"secretsmanager.{ctx.region}.amazonaws.com"}}},
            ],
        }),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return role_arn, secret_arn


def _create_proxy_with_retry(rds, *, timeout_s=180.0, **kwargs):
    """CreateDBProxy can fail transiently while the freshly-created IAM role has not yet
    propagated to be assumable by rds.amazonaws.com; poll (bounded) instead of a bare sleep."""
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return rds.create_db_proxy(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue":
                raise
            last_exc = exc
            time.sleep(2)
    raise AssertionError(f"CreateDBProxy did not succeed within {timeout_s}s (IAM propagation?): {last_exc!r}")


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


def _delete_proxy(rds, name):
    """Delete the proxy once it leaves 'creating'; not-found is clean."""
    deadline = time.monotonic() + 900.0
    while True:
        try:
            proxies = rds.describe_db_proxies(DBProxyName=name)["DBProxies"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBProxyNotFoundFault":
                return
            raise
        if not proxies:
            return
        if proxies[0]["Status"] != "creating":
            try:
                rds.delete_db_proxy(DBProxyName=name)
                _await_proxy_gone(rds, name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBProxyNotFoundFault":
                    return
                if code != "InvalidDBProxyStateFault" or time.monotonic() >= deadline:
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"DB proxy {name} still 'creating' after 900s; not deleted")
        time.sleep(2)


def _delete_proxy_log_group(logs, name, *, reads=3, interval_s=2, budget_s=180.0):
    """Delete the proxy's CloudWatch log group until ``reads`` consecutive reads find it absent.

    DeleteDBProxy does not remove its log group, and a buffered log event can recreate it after
    the delete; retry rather than treat one clean read as convergence."""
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
                raise AssertionError(
                    f"log group {name} still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _pg_first(host, port, password, *, sslmode, user, dbname):
    """The first login after 'available', retried only while the listener is not yet answering."""
    import psycopg

    deadline = time.monotonic() + 180
    while True:
        try:
            return psycopg.connect(host=host, port=port, user=user, password=password,
                                   dbname=dbname, sslmode=sslmode, connect_timeout=20,
                                   application_name="sim2real", autocommit=True)
        except psycopg.OperationalError as exc:
            if "FATAL" in str(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _plaintext_refusal(host, port, password, *, user, dbname):
    """The proxy's own FATAL message for a plaintext (sslmode=disable) login; an unexpected
    admission raises."""
    import psycopg

    try:
        conn = psycopg.connect(host=host, port=port, user=user, password=password, dbname=dbname,
                               sslmode="disable", connect_timeout=20, application_name="sim2real")
    except psycopg.OperationalError as exc:
        text = str(exc)
        marker = "FATAL:  "
        at = text.find(marker)
        if at < 0:
            return f"<no server FATAL in {text!r}>"
        message = text[at + len(marker):]
        return message.splitlines()[0].strip()
    try:
        own = _rows(conn, "SELECT current_user")
    finally:
        conn.close()
    raise AssertionError(f"expected the plaintext login to be refused, but it was admitted: {own!r}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A DBProxy with RequireTLS=true refuses a plaintext login with its own startup error, while
    the same credentials over TLS reach the target.
    """
    rds = ctx.client("rds")
    iam = ctx.client("iam")

    version = _default_version(rds, "postgres")
    db_class = _small_class(rds, "postgres", version)
    password = _password()
    subnet_group, sg_id, subnet_ids = _placement(ctx, 5432)
    _ensure_rds_service_linked_role(iam)
    role_arn, secret_arn = _create_proxy_role_and_secret(ctx, password)

    inst_id = ctx.unique_name("sim2real-behav-pxtls-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine="postgres", EngineVersion=version,
        DBInstanceClass=db_class, AllocatedStorage=20, StorageType="gp3",
        MasterUsername=_ADMIN, MasterUserPassword=password, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], PubliclyAccessible=False, BackupRetentionPeriod=0,
        MultiAZ=False, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    _poll_until(lambda: _instance(rds, inst_id),
               lambda i: i is not None and i.get("DBInstanceStatus") == "available",
               timeout_s=1800, interval_s=2, description=f"db instance {inst_id} available")

    proxy_name = ctx.unique_name("sim2real-behav-proxy-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _delete_proxy_log_group(logs, f"/aws/rds/proxy/{proxy_name}"))
    _create_proxy_with_retry(
        rds, DBProxyName=proxy_name, EngineFamily="POSTGRESQL", RoleArn=role_arn,
        VpcSubnetIds=subnet_ids, VpcSecurityGroupIds=[sg_id],
        Auth=[{"AuthScheme": "SECRETS", "SecretArn": secret_arn, "IAMAuth": "DISABLED"}],
        RequireTLS=True, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_proxy(rds, proxy_name))
    proxy = _poll_until(lambda: rds.describe_db_proxies(DBProxyName=proxy_name)["DBProxies"][0],
                        lambda p: p["Status"] == "available", timeout_s=900, interval_s=2,
                        description=f"db proxy {proxy_name} available")
    assert proxy["RequireTLS"] is True, proxy["RequireTLS"]

    rds.register_db_proxy_targets(DBProxyName=proxy_name, DBInstanceIdentifiers=[inst_id])
    target = _poll_until(
        lambda: next(t for t in rds.describe_db_proxy_targets(DBProxyName=proxy_name)["Targets"]
                    if t.get("RdsResourceId") == inst_id),
        lambda t: t["TargetHealth"]["State"] == "AVAILABLE", timeout_s=600, interval_s=2,
        description=f"proxy target {inst_id} AVAILABLE",
    )
    assert target["TargetHealth"]["State"] == "AVAILABLE", target["TargetHealth"]

    proxy_host, proxy_port = ctx.endpoint_host(proxy["Endpoint"], 5432)

    message = _plaintext_refusal(proxy_host, proxy_port, password, user=_ADMIN, dbname="postgres")
    expected = "This RDS Proxy requires TLS connections"
    assert message == expected, (
        f"a plaintext login to a RequireTLS proxy must be refused with {expected!r}; got {message!r}"
    )

    # Positive control: the same credentials over TLS reach the target.
    tls = _pg_first(proxy_host, proxy_port, password, sslmode="require", user=_ADMIN, dbname="postgres")
    try:
        who = _rows(tls, "SELECT current_user")
        assert who == [(_ADMIN,)], f"TLS login through the proxy must be admitted; got {who!r}"
    finally:
        tls.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
