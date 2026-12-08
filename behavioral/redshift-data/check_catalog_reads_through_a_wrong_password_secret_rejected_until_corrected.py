"""catalog-reads-through-a-wrong-password-secret-rejected-until-corrected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catalog-reads-through-a-wrong-password-secret-rejected-until-corrected"
GROUP = "secret-authentication-rejected"
SERVICES = ["redshift-data"]

_HOME = "ledgerdb"
_RPU = 8
_READY_DEADLINE_S = 900.0
_GONE_DEADLINE_S = 600.0
_SQL_DEADLINE_S = 240.0
_SECRET_DEADLINE_S = 120.0
_ENDED = ("FINISHED", "FAILED", "ABORTED")
_COLUMNS = [("item_code", "varchar"), ("amount", "int8")]
_STATEMENT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(:\d{1,2})?", re.I)


def _wait_s(ctx, ceiling: float, floor: float = 30.0) -> float:
    """A wait bound no longer than ``ceiling`` and the runner's remaining time, never under ``floor``."""
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(floor, min(ceiling, left - 30.0))


def _poll(read, settled, label: str, budget_s: float):
    """Re-read every 2 s until ``settled(value)``; raise naming ``label`` and the last value."""
    give_up = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > give_up:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _refused(call):
    """``(code, HTTP status, message)`` of the refusal ``call()`` raises; an answer raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call should have been refused, it answered {answer!r}")


def _missing_ok(undo, *codes: str):
    """A teardown that treats only the resource's own not-found ``codes`` as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _retire_workgroup(ctx, rss, name: str) -> None:
    """Delete the workgroup, retrying while it is busy, then wait until it reads not found."""
    for attempt in range(8):
        try:
            rss.delete_workgroup(workgroupName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(3 * 2 ** attempt, 30))

    def absent() -> bool:
        try:
            rss.get_workgroup(workgroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(absent, bool, f"workgroup {name} deletion", _wait_s(ctx, _GONE_DEADLINE_S))


def _retire_namespace(rss, name: str) -> None:
    """Delete the namespace; a ConflictException means its workgroup is still going away."""
    for attempt in range(8):
        try:
            rss.delete_namespace(namespaceName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(3 * 2 ** attempt, 30))


def _secret(ctx, sm, label: str, user: str, password: str) -> str:
    arn = sm.create_secret(
        Name=ctx.unique_name(f"sim2real-rsd-{label}-"),
        SecretString=json.dumps({"username": user, "password": password}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_missing_ok(
        lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    assert arn.startswith("arn:") and ":secretsmanager:" in arn and ":secret:" in arn, (
        f"CreateSecret must return a Secrets Manager secret ARN, got one of length {len(arn)}"
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListTables and DescribeTable through a secret holding the wrong password are refused with
    the database's authentication failure, while a correct secret reads the table; once that
    secret's value is corrected, the identical calls return the same catalog.
    """
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")
    sm = ctx.client("secretsmanager")
    db_user = "ledgerowner"
    db_password = "Lg7" + secrets.token_hex(12)
    namespace = ctx.unique_name("sim2real-rsd-ns-")
    workgroup = ctx.unique_name("sim2real-rsd-wg-")
    label = [{"key": "sim2real", "value": CHECK}]

    rss.create_namespace(namespaceName=namespace, dbName=_HOME, adminUsername=db_user,
                         adminUserPassword=db_password, tags=label)
    ctx.on_cleanup(lambda: _retire_namespace(rss, namespace))
    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=_RPU,
                         publiclyAccessible=False, subnetIds=ctx.network().subnet_ids, tags=label)
    ctx.on_cleanup(lambda: _retire_workgroup(ctx, rss, workgroup))
    _poll(lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"]["status"],
          lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE",
          _wait_s(ctx, _READY_DEADLINE_S))

    right = _secret(ctx, sm, "ok", db_user, db_password)
    wrong = _secret(ctx, sm, "bad", db_user, "Qx4" + secrets.token_hex(12))
    target = {"WorkgroupName": workgroup, "Database": _HOME}

    table = ctx.unique_name("ledger_").replace("-", "_")
    sid = rd.execute_statement(
        Sql=f"create table {table} (item_code varchar(16), amount bigint)", SecretArn=right,
        **target,
    )["Id"]
    assert isinstance(sid, str) and _STATEMENT_ID.fullmatch(sid), (
        f"ExecuteStatement must return a UUID statement id, got {type(sid).__name__} "
        f"of length {len(sid) if isinstance(sid, str) else 0}"
    )
    ended = _poll(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _ENDED,
                  f"CREATE TABLE {sid}", _wait_s(ctx, _SQL_DEADLINE_S))
    assert ended["Status"] == "FINISHED", (
        f"CREATE TABLE through the correct secret ended {ended['Status']!r}: {ended.get('Error')!r}"
    )

    def listing(arn):
        return rd.list_tables(SecretArn=arn, SchemaPattern="public", TablePattern=table,
                              **target)["Tables"]

    def columns(arn):
        got = rd.describe_table(SecretArn=arn, Schema="public", Table=table, **target)
        return [(c["name"], c["typeName"]) for c in got["ColumnList"]]

    expected_listing = [{"name": table, "schema": "public", "type": "TABLE"}]
    assert listing(right) == expected_listing, (
        f"ListTables through the correct secret listed {listing(right)!r}"
    )
    assert columns(right) == _COLUMNS, (
        f"DescribeTable through the correct secret described {columns(right)!r}"
    )

    denial = ("ValidationException", 400,
              f'FATAL: password authentication failed for user "{db_user}"')
    got = _refused(lambda: listing(wrong))
    assert got == denial, f"ListTables through the wrong-password secret answered {got!r}"
    got = _refused(lambda: columns(wrong))
    assert got == denial, f"DescribeTable through the wrong-password secret answered {got!r}"

    assert listing(right) == expected_listing, (
        f"after the refusals the correct secret listed {listing(right)!r}"
    )

    sm.put_secret_value(SecretId=wrong,
                        SecretString=json.dumps({"username": db_user, "password": db_password}))

    def listing_or_denial():
        try:
            return listing(wrong)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                   exc.response["Error"].get("Message"))
            if got != denial:
                raise
            return None

    healed = _poll(listing_or_denial, lambda v: v is not None,
                   "ListTables through the corrected secret", _wait_s(ctx, _SECRET_DEADLINE_S))
    assert healed == expected_listing, (
        f"ListTables through the corrected secret listed {healed!r}"
    )
    assert columns(wrong) == _COLUMNS, (
        f"DescribeTable through the corrected secret described {columns(wrong)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
