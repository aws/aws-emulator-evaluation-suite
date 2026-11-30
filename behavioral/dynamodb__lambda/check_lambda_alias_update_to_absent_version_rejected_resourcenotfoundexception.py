"""lambda-alias-update-to-absent-version-rejected-resourcenotfoundexception."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "lambda-alias-update-to-absent-version-rejected-resourcenotfoundexception"
GROUP = "config-propagation"
SERVICES = ["dynamodb", "lambda"]

_HANDLER = """
import os


def handler(event, context):
    return {"table": os.environ["VALIDATION_TABLE"]}
"""


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAlias to a never-published version fails ResourceNotFoundException and the alias still
    resolves to its prior version; the same call against an existing version then moves it.
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")

    table = ctx.unique_name("sim2real-scn-aliasref-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: _delete_table(ctx, table))
    _poll_until(
        lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {table} reaches ACTIVE",
    )

    role_arn = _make_role(ctx)
    fn = ctx.unique_name("sim2real-scn-aliasfn-")
    _create_function_when_role_assumable(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)},
        Timeout=15,
        Environment={"Variables": {"VALIDATION_TABLE": table}},
    )
    ctx.on_cleanup(lambda: _delete_function(ctx, fn))
    _poll_until(
        lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
        lambda s: s == "Active",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reaches Active",
    )

    # --- full setup: two real versions and an alias on the first.
    v1 = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"VALIDATION_TABLE": table, "GEN": "2"}}
    )
    _poll_until(
        lambda: lam.get_function_configuration(FunctionName=fn).get("LastUpdateStatus"),
        lambda s: s == "Successful",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reports LastUpdateStatus Successful",
    )
    v2 = lam.publish_version(FunctionName=fn)["Version"]
    assert [v1, v2] == ["1", "2"], f"expected versions 1 and 2, got {[v1, v2]!r}"

    alias = "stable"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=v1)
    ctx.on_cleanup(lambda: _delete_alias(ctx, fn, alias))
    assert lam.get_alias(FunctionName=fn, Name=alias)["FunctionVersion"] == v1, (
        f"the alias should start on version {v1!r}"
    )

    # --- break exactly one thing: aim the alias at a version that was never published.
    absent = "97"
    code, message = _error(
        lambda: lam.update_alias(FunctionName=fn, Name=alias, FunctionVersion=absent)
    )
    expected = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{absent}"
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"pointing an alias at unpublished version {absent!r} must be rejected "
        f"ResourceNotFoundException {expected!r}, got {code!r}: {message!r}"
    )

    # --- the effect is absent: the alias is unchanged and still resolves.
    after = lam.get_alias(FunctionName=fn, Name=alias)
    assert after["FunctionVersion"] == v1, (
        f"the rejected update moved the alias to {after['FunctionVersion']!r}; it must still be "
        f"{v1!r}"
    )
    resolved = lam.get_function_configuration(FunctionName=fn, Qualifier=alias)
    assert resolved["Version"] == v1, (
        f"a qualified read through the alias resolves to version {resolved['Version']!r}, not {v1!r} "
        f"-- the alias is dangling"
    )
    assert resolved["Environment"]["Variables"] == {"VALIDATION_TABLE": table}, (
        f"version {v1} predates the GEN variable, so the alias must still see only the table: "
        f"{resolved['Environment']['Variables']!r}"
    )

    # --- the positive control: the same call against a version that exists does move the alias.
    lam.update_alias(FunctionName=fn, Name=alias, FunctionVersion=v2)
    moved = lam.get_alias(FunctionName=fn, Name=alias)
    assert moved["FunctionVersion"] == v2, (
        f"the control update should move the alias to {v2!r}, got {moved['FunctionVersion']!r} -- so "
        f"UpdateAlias works and only the absent version was ever rejected"
    )
    assert lam.get_function_configuration(FunctionName=fn, Qualifier=alias)["Environment"][
        "Variables"
    ] == {"VALIDATION_TABLE": table, "GEN": "2"}, (
        "after the control move the alias must resolve to version 2's environment"
    )


def _error(fn) -> tuple[str, str]:
    """Return the AWS (code, message) fn() raises; raise if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _zip(source: str) -> bytes:
    """A deployment package built in memory, so no asset upload and no bootstrap bucket."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_role(ctx) -> str:
    """A minimal Lambda execution role. This check never invokes, so only the trust policy matters."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-aliasrole-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role))
    iam.attach_role_policy(
        RoleName=role,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )
    return arn


def _create_function_when_role_assumable(lam, **kwargs) -> None:
    """create_function, retrying only while Lambda refuses the fresh role as not yet assumable.

    IAM propagation has no API to poll; the "cannot be assumed" error is the observable condition.
    """
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(**kwargs)
            return
        except lam.exceptions.InvalidParameterValueException as exc:
            if "cannot be assumed" not in str(exc):
                raise
            last = exc
        time.sleep(3.0)
    raise AssertionError(f"the role never became assumable by Lambda within 120s: {last}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_table(ctx, table: str) -> None:
    try:
        ctx.client("dynamodb").delete_table(TableName=table)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete table {table}: {exc}") from exc


def _delete_alias(ctx, fn: str, alias: str) -> None:
    try:
        ctx.client("lambda").delete_alias(FunctionName=fn, Name=alias)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete alias {alias} on {fn}: {exc}") from exc


def _delete_function(ctx, fn: str) -> None:
    try:
        try:
            ctx.client("lambda").delete_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    finally:
        try:
            ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _delete_role(ctx, role: str) -> None:
    iam = ctx.client("iam")
    try:
        for policy in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role, PolicyArn=policy["PolicyArn"])
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchEntity",):
            raise RuntimeError(f"could not delete role {role}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
