"""secret-arn-statement-runs-as-the-secret-database-user."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secret-arn-statement-runs-as-the-secret-database-user"
GROUP = "authentication"
SERVICES = ["redshift-data"]

_DATABASE = "credsdb"
_ADMIN = "vaultadmin"
_BASE_RPU = 8
_AVAILABLE_DEADLINE_S = 900.0
_TEARDOWN_DEADLINE_S = 600.0
_SQL_DEADLINE_S = 240.0
_DONE = ("FINISHED", "FAILED", "ABORTED")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _until(read, done, what, budget_s):
    """Read until ``done`` holds; raise naming ``what`` and the last read after ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _workgroup_absent(rss, name):
    try:
        rss.get_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_workgroup(rss, name):
    """Delete the workgroup and wait until it is gone, so its namespace can be deleted after it."""
    stop = time.monotonic() + _TEARDOWN_DEADLINE_S
    for attempt in range(10):
        try:
            rss.delete_workgroup(workgroupName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    _until(lambda: _workgroup_absent(rss, name), bool, f"workgroup {name} deletion",
           max(1.0, stop - time.monotonic()))


def _drop_namespace(rss, name):
    """Delete the namespace once no workgroup holds it; ConflictException means one still does."""
    for attempt in range(10):
        try:
            rss.delete_namespace(namespaceName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _drop_secret(sm, arn):
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _run(rd, wg, text, **auth):
    """Run ``text`` to its end and return the final DescribeStatement."""
    sid = rd.execute_statement(WorkgroupName=wg, Database=_DATABASE, Sql=text, **auth)["Id"]
    assert isinstance(sid, str) and _UUID.fullmatch(sid), (
        f"ExecuteStatement must return a lowercase UUID Id, got one of length {len(str(sid))}"
    )
    final = _until(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _DONE,
                   f"statement {text!r} ending", _SQL_DEADLINE_S)
    assert final["Status"] == "FINISHED", (
        f"statement {text!r} ended {final['Status']!r}: {final.get('Error')!r}"
    )
    return final


def _single_string(rd, sid):
    records = rd.get_statement_result(Id=sid)["Records"]
    assert len(records) == 1 and len(records[0]) == 1, f"expected one value, got {records!r}"
    return records[0][0]["stringValue"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A statement sent with a SecretArn runs as the database user the secret names, a table it
    creates is owned by that user and named by ListTables, and a secretless statement runs as a
    different, IAM-prefixed user.
    """
    rss = ctx.client("redshift-serverless")
    sm = ctx.client("secretsmanager")
    rd = ctx.client("redshift-data")
    ns = ctx.unique_name("sim2real-sec-ns-")
    wg = ctx.unique_name("sim2real-sec-wg-")
    password = "Zq7" + ctx.unique_name("sim2real")
    label = [{"key": "sim2real", "value": CHECK}]

    rss.create_namespace(namespaceName=ns, dbName=_DATABASE, adminUsername=_ADMIN,
                         adminUserPassword=password, tags=label)
    ctx.on_cleanup(lambda: _drop_namespace(rss, ns))
    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=_BASE_RPU, publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids, tags=label,
    )
    ctx.on_cleanup(lambda: _drop_workgroup(rss, wg))

    secret_name = ctx.unique_name("sim2real-sec-login-")
    secret = sm.create_secret(
        Name=secret_name,
        SecretString=json.dumps({"username": _ADMIN, "password": password}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda arn=secret: _drop_secret(sm, arn))
    arn_shape = (rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                 rf":secret:{re.escape(secret_name)}-[A-Za-z0-9]{{6}}")
    assert re.fullmatch(arn_shape, secret), (
        f"CreateSecret must return the secret's ARN in this Region and account ending in its name "
        f"and a 6-character suffix, got one of length {len(secret)}"
    )
    _until(lambda: rss.get_workgroup(workgroupName=wg)["workgroup"]["status"],
           lambda s: s == "AVAILABLE", f"workgroup {wg} becoming AVAILABLE", _AVAILABLE_DEADLINE_S)

    who = _run(rd, wg, "select current_user", SecretArn=secret)
    assert who["SecretArn"] == secret, (
        f"DescribeStatement must report the secret the statement used, got {who.get('SecretArn')!r}"
    )
    assert _single_string(rd, who["Id"]) == _ADMIN, (
        f"a SecretArn statement must run as {_ADMIN!r}, got {_single_string(rd, who['Id'])!r}"
    )

    table = ctx.unique_name("sim2real_sec_t_").replace("-", "_")
    _run(rd, wg, f"create table {table} (n int)", SecretArn=secret)
    owner = _run(rd, wg, f"select tableowner from pg_tables where tablename = '{table}'",
                 SecretArn=secret)
    assert _single_string(rd, owner["Id"]) == _ADMIN, (
        f"the table must be owned by the secret's user, got {_single_string(rd, owner['Id'])!r}"
    )
    listed = rd.list_tables(WorkgroupName=wg, Database=_DATABASE, SecretArn=secret,
                            TablePattern=table)["Tables"]
    assert listed == [{"name": table, "schema": "public", "type": "TABLE"}], (
        f"ListTables through the secret must list the table, got {listed!r}"
    )

    iam = _run(rd, wg, "select current_user")
    iam_user = _single_string(rd, iam["Id"])
    assert iam_user != _ADMIN and iam_user.startswith("IAM"), (
        f"a secretless statement must run as an IAM-derived user, not {_ADMIN!r}; "
        f"got a user of length {len(iam_user)} starting {iam_user[:4]!r}"
    )
    assert "SecretArn" not in iam, (
        f"a secretless statement must report no SecretArn, got {iam.get('SecretArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
