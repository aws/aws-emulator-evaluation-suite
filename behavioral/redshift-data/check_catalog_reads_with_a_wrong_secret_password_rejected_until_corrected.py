"""catalog-reads-with-a-wrong-secret-password-rejected-until-corrected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catalog-reads-with-a-wrong-secret-password-rejected-until-corrected"
GROUP = "authentication"
SERVICES = ["redshift-data"]

_DB = "dev"
_DB_USER = "catalogreader"
_RPU = 8
_AVAILABLE_DEADLINE_S = 900.0
_TEARDOWN_DEADLINE_S = 600.0
_SECRET_ARN = re.compile(r"arn:aws[\w-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w/+=.@-]+-[A-Za-z0-9]{6}")


def _password() -> str:
    """A password meeting the namespace's complexity rule: upper, lower and a digit."""
    return "Qp7" + secrets.token_hex(12)


def _refusal(call):
    """(code, HTTP status, message) of the ClientError call() raises; a success raises."""
    try:
        result = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _workgroup_gone(rss, name):
    try:
        rss.get_workgroup(workgroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _namespace_gone(rss, name):
    try:
        rss.get_namespace(namespaceName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_until_gone(ctx, delete, gone, what):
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
    _poll(ctx, gone, bool, f"{what} deleted", _TEARDOWN_DEADLINE_S)


def _databases(rsd, workgroup, secret_arn):
    names = []
    for page in rsd.get_paginator("list_databases").paginate(
        WorkgroupName=workgroup, Database=_DB, SecretArn=secret_arn
    ):
        names.extend(page["Databases"])
    return names


def _schemas(rsd, workgroup, secret_arn):
    names = []
    for page in rsd.get_paginator("list_schemas").paginate(
        WorkgroupName=workgroup, Database=_DB, SecretArn=secret_arn
    ):
        names.extend(page["Schemas"])
    return names


def _try_databases(rsd, workgroup, secret_arn):
    """The database list, or None while the secret's login is still refused."""
    try:
        return _databases(rsd, workgroup, secret_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationException":
            return None
        raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListDatabases and ListSchemas through a secret whose password the database refuses are refused
    by the call itself with ValidationException and the login error, while the right password lists;
    once the secret holds the right password the same calls list the database and its public schema.
    """
    rss = ctx.client("redshift-serverless")
    rsd = ctx.client("redshift-data")
    sm = ctx.client("secretsmanager")
    namespace = ctx.unique_name("sim2real-rsd-wrongpw-ns-")
    workgroup = ctx.unique_name("sim2real-rsd-wrongpw-wg-")
    db_password = _password()

    rss.create_namespace(namespaceName=namespace, dbName=_DB, adminUsername=_DB_USER,
                         adminUserPassword=db_password)
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: rss.delete_namespace(namespaceName=namespace),
        lambda: _namespace_gone(rss, namespace), f"namespace {namespace}"))
    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=_RPU,
                         publiclyAccessible=False, subnetIds=ctx.network().subnet_ids)
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: rss.delete_workgroup(workgroupName=workgroup),
        lambda: _workgroup_gone(rss, workgroup), f"workgroup {workgroup}"), holds_earlier=True)

    right_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rsd-rightpw-"),
        SecretString=json.dumps({"username": _DB_USER, "password": db_password}),
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=right_arn, ForceDeleteWithoutRecovery=True))
    assert _SECRET_ARN.fullmatch(right_arn), f"secret ARN has an unexpected shape: {right_arn!r}"
    wrong_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rsd-wrongpw-"),
        SecretString=json.dumps({"username": _DB_USER, "password": _password()}),
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=wrong_arn, ForceDeleteWithoutRecovery=True))
    assert _SECRET_ARN.fullmatch(wrong_arn), f"secret ARN has an unexpected shape: {wrong_arn!r}"

    _poll(ctx, lambda: rss.get_workgroup(workgroupName=workgroup)["workgroup"]["status"],
          lambda s: s == "AVAILABLE", f"workgroup {workgroup} AVAILABLE", _AVAILABLE_DEADLINE_S)

    # The right password lists the database and its default schema.
    listed = _databases(rsd, workgroup, right_arn)
    assert _DB in listed, f"ListDatabases with the right password did not name {_DB!r}: {listed!r}"
    schemas = _schemas(rsd, workgroup, right_arn)
    assert "public" in schemas, f"ListSchemas with the right password lacked 'public': {schemas!r}"

    # The wrong password is refused synchronously by both catalog reads.
    refused = ("ValidationException", 400,
               f'FATAL: password authentication failed for user "{_DB_USER}"')
    got = _refusal(lambda: rsd.list_databases(WorkgroupName=workgroup, Database=_DB,
                                              SecretArn=wrong_arn))
    assert got == refused, f"ListDatabases with the wrong password: {got!r}, expected {refused!r}"
    got = _refusal(lambda: rsd.list_schemas(WorkgroupName=workgroup, Database=_DB,
                                            SecretArn=wrong_arn))
    assert got == refused, f"ListSchemas with the wrong password: {got!r}, expected {refused!r}"

    # The refusal left the right secret's login working.
    again = _databases(rsd, workgroup, right_arn)
    assert _DB in again, f"after the refusals the right password no longer lists {_DB!r}: {again!r}"

    # Correct the refused secret: the identical calls now list.
    sm.put_secret_value(SecretId=wrong_arn,
                        SecretString=json.dumps({"username": _DB_USER, "password": db_password}))
    healed = _poll(ctx, lambda: _try_databases(rsd, workgroup, wrong_arn),
                   lambda v: v is not None, "ListDatabases through the corrected secret", 120.0)
    assert sorted(healed) == sorted(listed), (
        f"the corrected secret lists {sorted(healed)!r}, the right one listed {sorted(listed)!r}"
    )
    healed_schemas = _schemas(rsd, workgroup, wrong_arn)
    assert "public" in healed_schemas, (
        f"ListSchemas through the corrected secret lacked 'public': {healed_schemas!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
