"""statements-through-a-wrong-secret-password-accepted-then-failed."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "statements-through-a-wrong-secret-password-accepted-then-failed"
GROUP = "authentication"
SERVICES = ["redshift-data"]

_DB = "dev"
_DB_USER = "stmtrunner"
_RPU = 8
_AVAILABLE_DEADLINE_S = 900.0
_TEARDOWN_DEADLINE_S = 600.0
_ENDED = ("FINISHED", "FAILED", "ABORTED")
_STATEMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SECRET_ARN = re.compile(r"arn:aws[\w-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w/+=.@-]+-[A-Za-z0-9]{6}")


def _password() -> str:
    """A password meeting the namespace's complexity rule: upper, lower and a digit."""
    return "Wm4" + secrets.token_hex(12)


def _poll(ctx, read, done, what, cap_s):
    """read() until done(value), within the check's remaining time; the last value otherwise fails."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} not reached in {budget:.0f}s; last {value!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _gone(read):
    """True once read() raises ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_until_gone(ctx, delete, read, what):
    """Delete once the holder lets go (ConflictException waits), then wait until it reads gone."""
    for attempt in range(10):
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    _poll(ctx, lambda: _gone(read), bool, f"{what} deleted", _TEARDOWN_DEADLINE_S)


def _ended(ctx, rsd, statement_id):
    """DescribeStatement once the statement reaches an ended status."""
    return _poll(ctx, lambda: rsd.describe_statement(Id=statement_id),
                 lambda d: d["Status"] in _ENDED, f"statement {statement_id} ended", 240.0)


def _accepted_id(response, what):
    sid = response["Id"]
    assert _STATEMENT_ID.fullmatch(sid), f"{what} returned an Id of unexpected shape: {sid!r}"
    return sid


def _batch_results(rsd, described, what):
    """Each sub-statement of a finished batch, in order: its status and the rows read by its own Id."""
    subs = described["SubStatements"]
    ids = [s["Id"] for s in subs]
    expected_ids = [f"{described['Id']}:{n}" for n in range(1, len(subs) + 1)]
    assert ids == expected_ids, f"{what} sub-statement ids {ids!r}, expected {expected_ids!r}"
    return [(s["Status"], rsd.get_statement_result(Id=s["Id"])["Records"]) for s in subs]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteStatement and BatchExecuteStatement through a secret whose password the database refuses
    are accepted with an Id, then end FAILED with the login error and no result set; once the secret
    holds the right password the identical statement and batch finish and return their rows.
    """
    rss = ctx.client("redshift-serverless")
    rsd = ctx.client("redshift-data")
    sm = ctx.client("secretsmanager")
    namespace = ctx.unique_name("sim2real-rsd-stmtpw-ns-")
    workgroup = ctx.unique_name("sim2real-rsd-stmtpw-wg-")
    db_password = _password()

    rss.create_namespace(namespaceName=namespace, dbName=_DB, adminUsername=_DB_USER,
                         adminUserPassword=db_password)
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: rss.delete_namespace(namespaceName=namespace),
        lambda: rss.get_namespace(namespaceName=namespace), f"namespace {namespace}"))
    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=_RPU,
                         publiclyAccessible=False, subnetIds=ctx.network().subnet_ids)
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: rss.delete_workgroup(workgroupName=workgroup),
        lambda: rss.get_workgroup(workgroupName=workgroup), f"workgroup {workgroup}"),
        holds_earlier=True)

    right_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rsd-stmtright-"),
        SecretString=json.dumps({"username": _DB_USER, "password": db_password}),
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=right_arn, ForceDeleteWithoutRecovery=True))
    assert _SECRET_ARN.fullmatch(right_arn), f"secret ARN has an unexpected shape: {right_arn!r}"
    wrong_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rsd-stmtwrong-"),
        SecretString=json.dumps({"username": _DB_USER, "password": _password()}),
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=wrong_arn, ForceDeleteWithoutRecovery=True))
    assert _SECRET_ARN.fullmatch(wrong_arn), f"secret ARN has an unexpected shape: {wrong_arn!r}"

    _poll(ctx, lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"]["status"],
          lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE", _AVAILABLE_DEADLINE_S)

    sql = "select 41 + 1 as answer"
    login_error = f'FATAL: password authentication failed for user "{_DB_USER}"'

    # Positive control: the right password runs the statement and returns its row.
    control = _accepted_id(rsd.execute_statement(
        WorkgroupName=workgroup, Database=_DB, SecretArn=right_arn, Sql=sql), "ExecuteStatement")
    done = _ended(ctx, rsd, control)
    assert done["Status"] == "FINISHED", f"control statement ended {done['Status']!r}: {done!r}"
    rows = rsd.get_statement_result(Id=control)["Records"]
    assert rows == [[{"longValue": 42}]], f"control statement returned {rows!r}"

    # Positive control for the batch: the right password runs both statements.
    batch_sqls = [sql, "select 7 as seven"]
    batch_rows = [("FINISHED", [[{"longValue": 42}]]), ("FINISHED", [[{"longValue": 7}]])]
    batch_control = _accepted_id(rsd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB, SecretArn=right_arn, Sqls=batch_sqls),
        "BatchExecuteStatement")
    batch_done = _ended(ctx, rsd, batch_control)
    assert batch_done["Status"] == "FINISHED", (
        f"control batch ended {batch_done['Status']!r}: {batch_done!r}"
    )
    got = _batch_results(rsd, batch_done, "control batch")
    assert got == batch_rows, f"control batch sub-statements returned {got!r}, expected {batch_rows!r}"

    # The wrong password: accepted with an Id, then FAILED with the login error.
    single = _accepted_id(rsd.execute_statement(
        WorkgroupName=workgroup, Database=_DB, SecretArn=wrong_arn, Sql=sql), "ExecuteStatement")
    failed = _ended(ctx, rsd, single)
    assert (failed["Status"], failed.get("Error")) == ("FAILED", login_error), (
        f"statement through the wrong password ended {failed['Status']!r} "
        f"with {failed.get('Error')!r}, expected FAILED with {login_error!r}"
    )
    assert failed["HasResultSet"] is False, f"a failed login reports a result set: {failed!r}"

    batch = _accepted_id(rsd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB, SecretArn=wrong_arn, Sqls=batch_sqls),
        "BatchExecuteStatement")
    batch_failed = _ended(ctx, rsd, batch)
    assert (batch_failed["Status"], batch_failed.get("Error")) == ("FAILED", login_error), (
        f"batch through the wrong password ended {batch_failed['Status']!r} "
        f"with {batch_failed.get('Error')!r}, expected FAILED with {login_error!r}"
    )
    assert batch_failed["HasResultSet"] is False, (
        f"a batch with a failed login reports a result set: {batch_failed!r}"
    )

    # Correct the secret: the identical statement through it now finishes with the same row.
    sm.put_secret_value(SecretId=wrong_arn,
                        SecretString=json.dumps({"username": _DB_USER, "password": db_password}))
    # The new secret value may take a moment to be read; a login refusal is retried a bounded time.
    for attempt in range(6):
        healed = _accepted_id(rsd.execute_statement(
            WorkgroupName=workgroup, Database=_DB, SecretArn=wrong_arn, Sql=sql),
            "ExecuteStatement")
        healed_done = _ended(ctx, rsd, healed)
        if healed_done.get("Error") != login_error or attempt == 5:
            break
        time.sleep(2)
    assert healed_done["Status"] == "FINISHED", (
        f"statement through the corrected secret ended {healed_done['Status']!r}: {healed_done!r}"
    )
    healed_rows = rsd.get_statement_result(Id=healed)["Records"]
    assert healed_rows == rows, f"the corrected secret returned {healed_rows!r}, control {rows!r}"

    # The identical batch through the corrected secret now finishes with the control's rows.
    batch_healed = _accepted_id(rsd.batch_execute_statement(
        WorkgroupName=workgroup, Database=_DB, SecretArn=wrong_arn, Sqls=batch_sqls),
        "BatchExecuteStatement")
    batch_healed_done = _ended(ctx, rsd, batch_healed)
    assert batch_healed_done["Status"] == "FINISHED", (
        f"batch through the corrected secret ended {batch_healed_done['Status']!r}: "
        f"{batch_healed_done!r}"
    )
    healed_got = _batch_results(rsd, batch_healed_done, "corrected-secret batch")
    assert healed_got == batch_rows, (
        f"corrected-secret batch sub-statements returned {healed_got!r}, expected {batch_rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
