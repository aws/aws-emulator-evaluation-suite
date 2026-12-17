"""snapshot-retention-optimizer-rejected-without-a-lake-formation-table-grant."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-retention-optimizer-rejected-without-a-lake-formation-table-grant"
GROUP = "lf-optimizer-permissions"
SERVICES = ["glue", "lakeformation"]

_KIND = "retention"
#: The catalog's refusal names the missing Lake Formation permission and the table; Glue
#: appends wrapper text with status codes and request ids, which is not graded.
_DENIED = "Insufficient Lake Formation permission(s): Required Describe on "
_WRAPPER = " (Service: "


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _retry_denied(fn, what: str, denied: str = "AccessDeniedException"):
    """``fn()`` retried on the ``denied`` code only, while a just-written IAM policy propagates."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-snapret-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, trust: dict, policy: dict) -> tuple[str, str]:
    """(name, arn) of a new role with one inline policy; its cleanup removes both."""
    name = ctx.unique_name("sim2real-xsvc-snapret-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="base", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="base"),
                             "NoSuchEntity"))
    return name, arn


def _drop_optimizer(glue, catalog: str, database: str, table: str) -> None:
    """Disable, let any run in flight finish, then delete the optimizer."""
    key = {"CatalogId": catalog, "DatabaseName": database, "TableName": table, "Type": _KIND}
    end = time.monotonic() + 40
    while True:
        runs = glue.list_table_optimizer_runs(**key).get("TableOptimizerRuns", [])
        if not any(r.get("eventType") in ("starting", "in_progress") for r in runs):
            break
        if time.monotonic() > end:
            raise AssertionError(f"an optimizer run is still in flight: {runs[:2]!r}")
        time.sleep(2)
    glue.delete_table_optimizer(**key)


def _config(role_arn: str) -> dict:
    return {"roleArn": role_arn, "enabled": True,
            "retentionConfiguration": {"icebergConfiguration": {
                "snapshotRetentionPeriodInDays": 6, "numberOfSnapshotsToRetain": 2}}}


def _grant(ctx, lf, role_arn: str, resource: dict, permissions: list[str]) -> None:
    """Grant and register the revoke; a just-created role is first called an invalid principal."""
    principal = {"DataLakePrincipalIdentifier": role_arn}
    for attempt in range(10):
        try:
            lf.grant_permissions(Principal=principal, Resource=resource, Permissions=permissions)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lf.revoke_permissions(
        Principal=principal, Resource=resource, Permissions=permissions),
        "EntityNotFoundException", "InvalidInputException"))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Turning on the snapshot retention optimizer for a Lake Formation governed Iceberg table is
    refused to a non-creator holding glue:UpdateTable and lakeformation:GetDataAccess in IAM, and
    the same request succeeds once Lake Formation grants it ALTER on the table.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/enable-snapshot-retention.html
    """
    glue, s3, iam = ctx.client("glue"), ctx.client("s3"), ctx.client("iam")
    lf = ctx.client("lakeformation")
    catalog = ctx.account
    bucket = _bucket(ctx, s3)
    stem = ctx.unique_name("sim2real_snapret_").replace("-", "_").lower()
    database, table = f"{stem}_db", f"{stem}_ledger"
    catalog_arns = [f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}"]

    _, worker_arn = _role(ctx, iam, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}, {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["glue:GetTable", "glue:UpdateTable"],
             "Resource": catalog_arns},
            {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"}]})

    # An empty default list keeps IAM_ALLOWED_PRINCIPALS off the table: Lake Formation decides.
    glue.create_database(DatabaseInput={"Name": database, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [{"Name": "entry_id", "Type": "bigint"}],
                              "Location": f"s3://{bucket}/{table}/"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                             "EntityNotFoundException"))
    on_table = {"Table": {"DatabaseName": database, "Name": table}}
    _grant(ctx, lf, worker_arn, on_table, ["ALL"])
    key = {"CatalogId": catalog, "DatabaseName": database, "TableName": table, "Type": _KIND}

    # Control: the table creator may enable the optimizer with this role.
    _retry_denied(lambda: glue.create_table_optimizer(
        **key, TableOptimizerConfiguration=_config(worker_arn)), "the creator's optimizer")
    ctx.on_cleanup(_teardown(lambda: _drop_optimizer(glue, catalog, database, table),
                             "EntityNotFoundException"))
    mine = glue.get_table_optimizer(**key)["TableOptimizer"]["configuration"]
    assert mine["enabled"] is True and mine["roleArn"] == worker_arn, (
        f"the creator's optimizer reads back as enabled={mine.get('enabled')!r}")
    _drop_optimizer(glue, catalog, database, table)

    op_name, op_arn = _role(ctx, iam, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]}, {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["glue:CreateTableOptimizer", "glue:GetTableOptimizer",
                        "glue:DeleteTableOptimizer", "glue:GetTable", "glue:GetDatabase",
                        "glue:UpdateTable", "lakeformation:GetDataAccess"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": worker_arn}]})
    creds = _retry_denied(lambda: ctx.client("sts").assume_role(
        RoleArn=op_arn, RoleSessionName="retention-operator")["Credentials"], "AssumeRole",
        denied="AccessDenied")
    operator = ctx.client("glue", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    # The operator's IAM policy is live once its GetDatabase is answered.
    _retry_denied(lambda: operator.get_database(Name=database), "the operator's GetDatabase")

    code, message = _refused(lambda: operator.create_table_optimizer(
        **key, TableOptimizerConfiguration=_config(worker_arn)))
    message = message.split(_WRAPPER, 1)[0]
    assert (code, message) == ("AccessDeniedException", f"{_DENIED}{table}"), (
        f"with no Lake Formation grant on the table got {code!r}: {message!r}")
    gone, _ = _refused(lambda: glue.get_table_optimizer(**key))
    assert gone == "EntityNotFoundException", f"the refused optimizer exists anyway ({gone!r})"

    _grant(ctx, lf, op_arn, on_table, ["ALTER"])
    _retry_denied(lambda: operator.create_table_optimizer(
        **key, TableOptimizerConfiguration=_config(worker_arn)), "the operator's optimizer")
    got = glue.get_table_optimizer(**key)["TableOptimizer"]["configuration"]
    kept = got["retentionConfiguration"]["icebergConfiguration"]
    assert got["enabled"] is True and (kept["snapshotRetentionPeriodInDays"],
                                       kept["numberOfSnapshotsToRetain"]) == (6, 2), (
        f"the operator's retention optimizer reads back as {got.get('enabled')!r}, {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
