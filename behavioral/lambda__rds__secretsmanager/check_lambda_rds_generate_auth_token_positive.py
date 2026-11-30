"""lambda-rds-generate-auth-token-positive."""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import time
import zipfile
from typing import Any

from behavioral_harness import tags

CHECK = "lambda-rds-generate-auth-token-positive"
GROUP = "sdk-call"
SERVICES = ["lambda", "rds", "secretsmanager"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A Lambda-generated IAM auth token really authenticates a native Postgres connection."""
    if not _has_psycopg() and not _has_psql():
        raise AssertionError(
            "neither the psycopg python driver nor the psql CLI is available in this environment; "
            "install one to exercise the native Postgres IAM-auth round trip."
        )

    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    sts = ctx.client("sts")
    secretsmanager = ctx.client("secretsmanager")
    account_id = sts.get_caller_identity()["Account"]

    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC available to provision a private RDS instance")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "subnet-id", "Values": ctx.network().private_subnet_ids}])["Subnets"]
    subnet_ids = [s["SubnetId"] for s in subnets][:2]
    if len(subnet_ids) < 2:
        raise AssertionError("shared network lacks 2+ private subnets required for an RDS DB subnet group")

    sg_name = ctx.unique_name("sim2real-iamauth-sg-")
    sg = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real rds iam auth test",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "true"}]}],
    )
    sg_id = sg["GroupId"]
    ctx.on_cleanup(lambda: _delete_security_group(ctx, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(5432)],
    )

    subnet_group_name = ctx.unique_name("sim2real-iamauth-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group_name,
        DBSubnetGroupDescription="sim2real",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name))

    db_id = ctx.unique_name("sim2real-iamauth-")
    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        Engine="postgres",
        DBInstanceClass="db.t4g.micro",
        MasterUsername="dbadmin",
        ManageMasterUserPassword=True,
        AllocatedStorage=20,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        EnableIAMDatabaseAuthentication=True,
        DBSubnetGroupName=subnet_group_name,
        VpcSecurityGroupIds=[sg_id],
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, db_id))
    inst = _wait_db_instance_available(ctx, db_id, timeout_s=1200)
    host = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))
    dbi_resource_id = inst["DbiResourceId"]

    secret_arn = inst["MasterUserSecret"]["SecretArn"]
    master_password = json.loads(secretsmanager.get_secret_value(SecretId=secret_arn)["SecretString"])["password"]

    iam_db_user = "iamuser"
    _retry(lambda: _pg_execute_ddl(host_dial, port_dial, "dbadmin", master_password, "postgres", f"CREATE USER {iam_db_user};", base_env=ctx.subprocess_env()))
    _pg_execute_ddl(host_dial, port_dial, "dbadmin", master_password, "postgres", f"GRANT rds_iam TO {iam_db_user};", base_env=ctx.subprocess_env())

    role_arn, _role_name = _create_lambda_role(
        ctx,
        [
            {
                "Effect": "Allow",
                "Action": "rds-db:connect",
                "Resource": f"arn:aws:rds-db:{ctx.region}:{account_id}:dbuser:{dbi_resource_id}/{iam_db_user}",
            }
        ],
    )
    fn_name = _create_lambda_function(ctx, role_arn, _CODE_TOKEN)

    body = _invoke_lambda(ctx, fn_name, {"host": host, "port": port, "db_user": iam_db_user})
    assert body["success"] is True, body
    token = body["token"]
    assert isinstance(token, str) and len(token) > 0, f"expected a non-empty IAM auth token string, got {token!r}"

    scalar = _retry(lambda: _pg_select_scalar(host_dial, port_dial, iam_db_user, token, "postgres", "SELECT 1;", base_env=ctx.subprocess_env()))
    assert str(scalar).strip() == "1", f"expected SELECT 1 over the IAM-token connection to return '1', got {scalar!r}"


_CODE_TOKEN = """
import boto3

def handler(event, context):
    client = boto3.client("rds")
    token = client.generate_db_auth_token(
        DBHostname=event["host"], Port=event["port"], DBUsername=event["db_user"]
    )
    return {"success": True, "token": token}
"""


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last}")


def _retry(fn, timeout_s: float = 120.0, interval_s: float = 5.0):
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - native driver/CLI errors vary by backend
            last_err = exc
            time.sleep(interval_s)
    raise last_err if last_err else AssertionError("retry exhausted without an error")


def _has_psycopg() -> bool:
    try:
        import psycopg  # noqa: F401

        return True
    except ImportError:
        return False


def _has_psql() -> bool:
    return shutil.which("psql") is not None


def _pg_execute_ddl(host: str, port: int, user: str, password: str, dbname: str, sql: str, *, base_env) -> None:
    if _has_psycopg():
        import psycopg

        conn = psycopg.connect(
            host=host, port=port, user=user, password=password, dbname=dbname, sslmode="require", connect_timeout=20,
            cursor_factory=psycopg.ClientCursor,
        )
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(sql)
        finally:
            conn.close()
        return
    if _has_psql():
        env = dict(base_env)
        env["PGPASSWORD"] = password
        env["PGSSLMODE"] = "require"
        result = subprocess.run(
            ["psql", "-h", host, "-p", str(port), "-U", user, "-d", dbname, "-c", sql],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        return
    raise RuntimeError("no postgres client available")


def _pg_select_scalar(host: str, port: int, user: str, password: str, dbname: str, sql: str, *, base_env) -> str:
    if _has_psycopg():
        import psycopg

        conn = psycopg.connect(
            host=host, port=port, user=user, password=password, dbname=dbname, sslmode="require", connect_timeout=20,
            cursor_factory=psycopg.ClientCursor,
        )
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                row = cur.fetchone()
                return str(row[0]) if row else ""
        finally:
            conn.close()
    if _has_psql():
        env = dict(base_env)
        env["PGPASSWORD"] = password
        env["PGSSLMODE"] = "require"
        result = subprocess.run(
            ["psql", "-h", host, "-p", str(port), "-U", user, "-d", dbname, "-t", "-A", "-c", sql],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        return result.stdout.strip()
    raise RuntimeError("no postgres client available")


def _wait_db_instance_available(ctx, db_id: str, timeout_s: float = 1200.0) -> dict[str, Any]:
    rds = ctx.client("rds")

    def probe():
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]

    return _poll_until(probe, lambda i: i["DBInstanceStatus"] == "available", timeout_s=timeout_s, interval_s=20.0)


def _delete_instance(ctx, db_id: str) -> None:
    rds = ctx.client("rds")
    try:
        rds.delete_db_instance(DBInstanceIdentifier=db_id, SkipFinalSnapshot=True)
    except rds.exceptions.DBInstanceNotFoundFault:
        return
    # The subnet group and security group teardowns run next and fail while the instance exists.
    deadline = _teardown_deadline(ctx)
    while True:
        try:
            status = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]["DBInstanceStatus"]
        except rds.exceptions.DBInstanceNotFoundFault:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"db instance {db_id} still {status!r} at the cleanup deadline")
        time.sleep(2)


# The suite's cleanup budget; one deadline is shared by the check's teardowns.
_CLEANUP_S = 1800.0
_DEADLINES: dict = {}


def _teardown_deadline(ctx) -> float:
    held = _DEADLINES.get(id(ctx))
    if held is None or held[0] is not ctx:
        held = _DEADLINES[id(ctx)] = (ctx, time.monotonic() + _CLEANUP_S)
    return held[1]


def _delete_security_group(ctx, sg_id: str) -> None:
    """Teardown: RDS ENIs can outlive the instance, so DependencyViolation is retried every 2 s to the
    shared cleanup deadline; InvalidGroup.NotFound means gone."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = _teardown_deadline(ctx)
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _lambda_zip_bytes(code: str, filename: str = "index.py") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, code)
    return buf.getvalue()


def _create_lambda_role(ctx, statements: list[dict]) -> tuple[str, str]:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-iamauth-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    basic_policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=basic_policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=basic_policy_arn))
    if statements:
        policy_name = f"{role_name}-inline"
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=policy_name,
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return role_arn, role_name


def _create_lambda_function(ctx, role_arn: str, code: str, timeout: int = 30) -> str:
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-iamauth-fn-")
    zip_bytes = _lambda_zip_bytes(code)
    last_err: Exception | None = None
    for _ in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": zip_bytes},
                Timeout=timeout,
                Tags={"sim2real": "true"},
            )
            break
        except lam.exceptions.InvalidParameterValueException as exc:
            last_err = exc
            time.sleep(3)
    else:
        raise last_err
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn_name


def _invoke_lambda(ctx, fn_name: str, payload: dict) -> dict[str, Any]:
    lam = ctx.client("lambda")
    last_err: Exception | None = None
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        try:
            resp = lam.invoke(FunctionName=fn_name, Payload=json.dumps(payload).encode())
            body = json.loads(resp["Payload"].read())
            if resp.get("FunctionError"):
                raise AssertionError(f"lambda invocation errored: {body}")
            return body
        except lam.exceptions.InvalidParameterValueException as exc:
            last_err = exc
            time.sleep(5)
            continue
    raise last_err if last_err else AssertionError("invoke never succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
