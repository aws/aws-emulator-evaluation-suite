"""lambda-published-version-pins-its-env-while-latest-moves."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "lambda-published-version-pins-its-env-while-latest-moves"
GROUP = "config-propagation"
SERVICES = ["dynamodb", "lambda"]

_HANDLER = """
import os
import boto3


def handler(event, context):
    table = os.environ["VALIDATION_TABLE"]
    ddb = boto3.client("dynamodb")
    ddb.put_item(
        TableName=table,
        Item={"id": {"S": event["id"]}, "status": {"S": "VALIDATED"}},
    )
    return {"table": table}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A published version's environment is immutable: after $LATEST is repointed at a new table,
    an invoke through the alias on version 1 still writes to the old table, $LATEST to the new one.
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")

    old_table = _make_table(ctx, ddb, "sim2real-scn-pinned-old-")
    new_table = _make_table(ctx, ddb, "sim2real-scn-pinned-new-")
    role_arn = _make_role(ctx)

    fn = ctx.unique_name("sim2real-scn-pinned-fn-")
    _create_function_when_role_assumable(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)},
        Timeout=30,
        Environment={"Variables": {"VALIDATION_TABLE": old_table}},
    )
    ctx.on_cleanup(lambda: _delete_function(ctx, fn))
    _poll_until(
        lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
        lambda s: s == "Active",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reaches Active",
    )

    # --- publish version 1 with the OLD table baked in, and point an alias at it.
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first PublishVersion must return version '1', got {version!r}"
    alias = "stable"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
    ctx.on_cleanup(lambda: _delete_alias(ctx, fn, alias))

    pinned_cfg = lam.get_function_configuration(FunctionName=fn, Qualifier=version)
    assert pinned_cfg["Environment"]["Variables"] == {"VALIDATION_TABLE": old_table}, (
        f"version 1 was published with VALIDATION_TABLE={old_table!r}, its configuration reports "
        f"{pinned_cfg['Environment']['Variables']!r}"
    )

    # --- repoint the UNQUALIFIED function at the new table.
    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"VALIDATION_TABLE": new_table}}
    )
    _poll_until(
        lambda: lam.get_function_configuration(FunctionName=fn).get("LastUpdateStatus"),
        lambda s: s == "Successful",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reports LastUpdateStatus Successful",
    )

    # --- the published version's configuration did NOT follow.
    still = lam.get_function_configuration(FunctionName=fn, Qualifier=version)
    assert still["Environment"]["Variables"] == {"VALIDATION_TABLE": old_table}, (
        f"updating $LATEST changed version 1's environment to "
        f"{still['Environment']['Variables']!r}; a published version is immutable"
    )
    assert lam.get_function_configuration(FunctionName=fn)["Environment"]["Variables"] == {
        "VALIDATION_TABLE": new_table
    }, "the unqualified function did not take the new environment"

    # --- the effect: two invokes, two tables. The alias goes to the old one, $LATEST to the new.
    via_alias = _invoke_with_iam_retry(lam, fn, {"id": "REQ-ALIAS"}, qualifier=alias)
    assert via_alias["table"] == old_table, (
        f"an invoke through alias {alias!r} (version {version}) wrote to {via_alias['table']!r}, "
        f"expected the pinned {old_table!r}"
    )
    via_latest = _invoke_with_iam_retry(lam, fn, {"id": "REQ-LATEST"})
    assert via_latest["table"] == new_table, (
        f"an unqualified invoke wrote to {via_latest['table']!r}, expected {new_table!r}"
    )

    assert _poll_ids(ddb, old_table, ["REQ-ALIAS"]) == ["REQ-ALIAS"], (
        f"the old table should hold only the alias invoke's item, holds {_ids(ddb, old_table)!r}"
    )
    assert _poll_ids(ddb, new_table, ["REQ-LATEST"]) == ["REQ-LATEST"], (
        f"the new table should hold only the $LATEST invoke's item, holds {_ids(ddb, new_table)!r}"
    )


def _zip(source: str) -> bytes:
    """A deployment package built in memory, so no asset upload and no bootstrap bucket."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_table(ctx, ddb, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: _delete_table(ctx, name))
    _poll_until(
        lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {name} reaches ACTIVE",
    )
    return name


def _make_role(ctx) -> str:
    """An execution role that may write DynamoDB and log.

    No API reports when a policy becomes effective, so first use retries AccessDenied, bounded.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-pinned-role-")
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
    iam.put_role_policy(
        RoleName=role,
        PolicyName="ddb",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "*"}
                ],
            }
        ),
    )
    return arn


def _invoke_with_iam_retry(lam, fn: str, payload: dict, qualifier: str | None = None) -> dict:
    """Invoke synchronously, retrying only while the failure is IAM propagation."""
    deadline = time.monotonic() + 120.0
    last = None
    kwargs: dict = {
        "FunctionName": fn,
        "InvocationType": "RequestResponse",
        "Payload": json.dumps(payload).encode(),
    }
    if qualifier:
        kwargs["Qualifier"] = qualifier
    while time.monotonic() < deadline:
        resp = lam.invoke(**kwargs)
        body = resp["Payload"].read().decode()
        if "FunctionError" not in resp:
            return json.loads(body)
        last = body
        if "AccessDenied" not in body and "AccessDeniedException" not in body:
            break
        time.sleep(4.0)
    raise AssertionError(f"invoking {fn} (qualifier {qualifier!r}) failed: {last!r}")


def _ids(ddb, table: str) -> list[str]:
    """Every stored id, paginated -- one Scan page is not the table."""
    ids: list[str] = []
    kwargs: dict = {"TableName": table, "ProjectionExpression": "id"}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(i["id"]["S"] for i in resp.get("Items") or [])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _poll_ids(ddb, table: str, expected: list[str]) -> list[str]:
    """Poll to the expected id set: Scan is eventually consistent on real AWS."""
    return _poll_until(
        lambda: _ids(ddb, table),
        lambda got: got == expected,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{table} holds ids {expected!r}",
    )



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
        # Lambda creates /aws/lambda/<name> implicitly and does not own it; left behind it bills.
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
