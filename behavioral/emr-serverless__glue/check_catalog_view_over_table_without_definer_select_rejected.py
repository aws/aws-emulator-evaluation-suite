"""catalog-view-over-table-without-definer-select-rejected."""
from __future__ import annotations

import base64
import gzip
import json
import random
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catalog-view-over-table-without-definer-select-rejected"
GROUP = "lake-formation-views"
SERVICES = ["emr-serverless", "glue"]

RELEASE = "emr-7.9.0"
_MARK = "VIEWPROBE "
_JOB_WAIT_S = 1200.0
_EMRS_ID = re.compile(r"[0-9a-z]{1,64}")

# The Spark driver runs every probe and prints one marked JSON line per probe, so a refused
# statement does not end the run and the refusal can be read from the driver's stdout.
_DRIVER = r'''
import base64, json, sys
from pyspark.sql import SparkSession

spark = SparkSession.builder.enableHiveSupport().getOrCreate()
for probe in json.loads(base64.b64decode(sys.argv[1]).decode("utf-8")):
    out = {"label": probe["label"]}
    try:
        spark.sql(probe["ddl"])
        out["ddl"] = "ok"
        if probe.get("query"):
            out["rows"] = [list(r) for r in spark.sql(probe["query"]).collect()]
    except Exception as exc:
        out["ddl"] = "error"
        java = getattr(exc, "java_exception", None)
        if java is not None:
            out["error_type"] = java.getClass().getName()
            # The engine appends a per-request error identifier after this separator.
            out["error"] = (java.getMessage() or "").split("; error identifier = ")[0]
        else:
            out["error_type"] = type(exc).__name__
            out["error"] = str(exc)
    print("VIEWPROBE " + json.dumps(out, default=str), flush=True)
spark.stop()
'''


def _gone(undo, *codes):
    """Run a delete, treating only the resource's own not-found codes as already deleted."""
    def run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run


def _cap(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-emrsv-").lower()[:60]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)
    ctx.on_cleanup(_gone(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, prefix, service, statements, pass_self=False):
    """A role with an inline policy; a definer role also trusts this account, so the views it
    owns can be read and dropped under its own Lake Formation permissions."""
    name = ctx.unique_name(prefix)[:64]
    if pass_self:
        # Glue checks that a view's definer may pass itself as the view's role.
        statements = statements + [{"Effect": "Allow", "Action": "iam:PassRole",
                                    "Resource": f"arn:aws:iam::{ctx.account}:role/{name}"}]
    principal = {"Service": service}
    if pass_self:
        principal["AWS"] = f"arn:aws:iam::{ctx.account}:root"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"created role ARN has an unexpected shape ({len(arn)} characters)")

    def drop():
        iam.delete_role_policy(RoleName=name, PolicyName="inline")
        iam.delete_role(RoleName=name)
    ctx.on_cleanup(_gone(drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _assume(ctx, role_arn):
    """Temporary credentials of ``role_arn``, waiting out IAM propagation of its trust."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn,
                                  RoleSessionName=ctx.unique_name("sim2real-")[:60])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    c = got["Credentials"]
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _default_database(ctx, glue):
    """The Hive client on the driver opens the catalog's `default` database at start."""
    try:
        glue.create_database(DatabaseInput={"Name": "default"})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AlreadyExistsException":
            raise
        return
    ctx.on_cleanup(_gone(lambda: glue.delete_database(Name="default"),
                         "EntityNotFoundException"))


def _register(ctx, lf, location_arn, role_arn):
    """Register the data prefix with Lake Formation, waiting out IAM propagation of its role."""
    for attempt in range(10):
        try:
            lf.register_resource(ResourceArn=location_arn, RoleArn=role_arn,
                                 UseServiceLinkedRole=False)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException",
                                                     "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: lf.deregister_resource(ResourceArn=location_arn),
                         "EntityNotFoundException"))


def _grant(ctx, lf, principal, resource, perms, grantable=()):
    """Grant, waiting out IAM propagation: a new role reads as an invalid principal at first."""
    for attempt in range(10):
        try:
            lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                 Resource=resource, Permissions=perms,
                                 PermissionsWithGrantOption=list(grantable))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: lf.revoke_permissions(
        Principal={"DataLakePrincipalIdentifier": principal},
        Resource=resource, Permissions=perms,
        PermissionsWithGrantOption=list(grantable)), "EntityNotFoundException"))


def _csv_table(ctx, glue, db, name, location):
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE", "Parameters": {"EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "int"}, {"Name": "amount", "Type": "int"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(_gone(lambda: glue.delete_table(DatabaseName=db, Name=name),
                         "EntityNotFoundException"))


def _application(ctx, emrs):
    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrsv-app-")[:64], releaseLabel=RELEASE, type="SPARK",
        clientToken=uuid.uuid4().hex,
        runtimeConfiguration=[{"classification": "spark-defaults", "properties": {
            "spark.emr-serverless.lakeformation.enabled": "true"}}],
        tags={"sim2real": CHECK})["applicationId"]
    assert _EMRS_ID.fullmatch(app_id), (
        f"created application id has an unexpected shape ({len(app_id)} characters)")

    def stop_and_delete():
        deadline = time.monotonic() + 240.0
        while True:
            state = emrs.get_application(applicationId=app_id)["application"]["state"]
            if state == "TERMINATED":
                return
            if state in ("CREATED", "STOPPED"):
                emrs.delete_application(applicationId=app_id)
                return
            if state == "STARTED":
                emrs.stop_application(applicationId=app_id)
            if time.monotonic() > deadline:
                raise AssertionError(f"application stayed {state!r} past its teardown wait")
            time.sleep(2)
    ctx.on_cleanup(_gone(stop_and_delete, "ResourceNotFoundException"))
    return app_id


def _run_probes(ctx, emrs, s3, app_id, role_arn, bucket, probes):
    """Run the probe driver to a terminal state and return (job run, probe lines by label)."""
    arg = base64.b64encode(json.dumps(probes).encode("utf-8")).decode("ascii")
    driver = {"sparkSubmit": {
        "entryPoint": f"s3://{bucket}/code/probes.py", "entryPointArguments": [arg],
        "sparkSubmitParameters": (
            "--conf spark.driver.cores=1 --conf spark.driver.memory=2g "
            "--conf spark.executor.cores=1 --conf spark.executor.memory=2g "
            "--conf spark.executor.instances=1 "
            "--conf spark.hadoop.hive.metastore.client.factory.class="
            "com.amazonaws.glue.catalog.metastore.AWSGlueDataCatalogHiveClientFactory")}}
    overrides = {"monitoringConfiguration": {
        "s3MonitoringConfiguration": {"logUri": f"s3://{bucket}/logs/"}}}
    deadline = time.monotonic() + _cap(ctx, _JOB_WAIT_S)
    run = None
    for attempt in range(5):
        run_id = emrs.start_job_run(
            applicationId=app_id, clientToken=uuid.uuid4().hex, executionRoleArn=role_arn,
            jobDriver=driver, configurationOverrides=overrides,
            tags={"sim2real": CHECK})["jobRunId"]
        assert _EMRS_ID.fullmatch(run_id), (
            f"started job run id has an unexpected shape ({len(run_id)} characters)")
        while True:
            run = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]
            if run["state"] in ("SUCCESS", "FAILED", "CANCELLED"):
                break
            if time.monotonic() > deadline:
                emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id)
                raise AssertionError(f"job run stayed {run['state']!r} past its wait")
            time.sleep(2)
        # A role created moments ago can still be unassumable by the service.
        if "assume" not in (run.get("stateDetails") or "").lower():
            break
        time.sleep(min(2 ** (attempt + 2), 30))
    assert run["state"] == "SUCCESS", (
        f"probe job ended {run['state']!r}: {run.get('stateDetails')!r}")
    key = f"logs/applications/{app_id}/jobs/{run['jobRunId']}/SPARK_DRIVER/stdout.gz"
    log_deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        try:
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey" or time.monotonic() > log_deadline:
                raise
            time.sleep(2)
    lines = gzip.decompress(body).decode("utf-8", "replace").splitlines()
    found = {}
    for line in lines:
        if line.startswith(_MARK):
            row = json.loads(line[len(_MARK):])
            found[row["label"]] = row
    assert sorted(found) == sorted(p["label"] for p in probes), (
        f"driver stdout carried probe results {sorted(found)!r}")
    return run, found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Data Catalog view is created only over base tables its definer can SELECT: a view over a
    table the definer may only DESCRIBE is refused and never reaches the catalog.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/SECTION-jobs-glue-data-catalog-views.html
    """
    s3, iam, glue = ctx.client("s3"), ctx.client("iam"), ctx.client("glue")
    lf, emrs = ctx.client("lakeformation"), ctx.client("emr-serverless")

    rng = random.Random(uuid.uuid4().int)
    amounts = [rng.randint(1, 9999) for _ in range(12)]
    rows = "".join(f"{i},{a}\n" for i, a in enumerate(amounts))

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="code/probes.py", Body=_DRIVER.encode("utf-8"))
    for part in ("readable", "described"):
        s3.put_object(Bucket=bucket, Key=f"data/{part}/rows.csv", Body=rows.encode("utf-8"))

    data_arn = f"arn:aws:s3:::{bucket}/data"
    lf_role = _role(ctx, iam, "sim2real-emrsv-lf-", "lakeformation.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/data/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}])
    # The runtime role is also the views' definer, which Glue and Lake Formation assume.
    job_role = _role(ctx, iam, "sim2real-emrsv-job-", [
        "emr-serverless.amazonaws.com", "glue.amazonaws.com", "lakeformation.amazonaws.com"], [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/code/*"]},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/logs/*"},
        {"Effect": "Allow",
         "Action": ["glue:Get*", "glue:Create*", "glue:Update*", "glue:DeleteTable"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"}],
        pass_self=True)
    _default_database(ctx, glue)
    db = ctx.unique_name("sim2real_emrsv_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db, "CreateTableDefaultPermissions": []})
    ctx.on_cleanup(_gone(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    _csv_table(ctx, glue, db, "readable", f"s3://{bucket}/data/readable/")
    _csv_table(ctx, glue, db, "described", f"s3://{bucket}/data/described/")
    definer_glue = ctx.client("glue", creds=_assume(ctx, job_role))
    for view in ("over_readable", "over_described"):
        ctx.on_cleanup(_gone(lambda v=view: definer_glue.delete_table(DatabaseName=db, Name=v),
                             "EntityNotFoundException"))
    # Registered after the tables exist: creating a table on a registered location needs a
    # data-location grant the caller does not hold.
    _register(ctx, lf, data_arn, lf_role)

    _grant(ctx, lf, job_role, {"Database": {"Name": db}}, ["DESCRIBE", "CREATE_TABLE"])
    _grant(ctx, lf, job_role, {"Table": {"DatabaseName": db, "Name": "readable"}},
           ["SELECT", "DESCRIBE"], grantable=["SELECT"])
    _grant(ctx, lf, job_role, {"Table": {"DatabaseName": db, "Name": "described"}},
           ["DESCRIBE"])

    app_id = _application(ctx, emrs)
    probes = [
        {"label": "readable",
         "ddl": f"CREATE PROTECTED MULTI DIALECT VIEW {db}.over_readable SECURITY DEFINER AS "
                f"SELECT id, amount FROM {db}.readable",
         "query": f"SELECT count(*), sum(amount) FROM {db}.over_readable"},
        {"label": "described",
         "ddl": f"CREATE PROTECTED MULTI DIALECT VIEW {db}.over_described SECURITY DEFINER AS "
                f"SELECT id, amount FROM {db}.described"},
    ]
    _, found = _run_probes(ctx, emrs, s3, app_id, job_role, bucket, probes)

    control = found["readable"]
    assert control["ddl"] == "ok", f"view over the SELECT-granted table was refused: {control!r}"
    assert control["rows"] == [[len(amounts), sum(amounts)]], (
        f"view over the granted table returned {control['rows']!r}, "
        f"expected {[[len(amounts), sum(amounts)]]!r}")
    view = definer_glue.get_table(DatabaseName=db, Name="over_readable")["Table"]
    definition = view.get("ViewDefinition") or {}
    assert definition.get("IsProtected") is True, f"created view definition {definition!r}"
    assert definition.get("Definer") == job_role, (
        f"view definer is {definition.get('Definer')!r}, expected the job runtime role")

    refused = found["described"]
    assert refused["ddl"] == "error", f"view over a DESCRIBE-only table was created: {refused!r}"
    assert (refused["error_type"], refused["error"]) == (
        "org.apache.spark.fgac.error.SparkFgacLakeFormationException",
        "Insufficient LakeFormation permissions to view any column in the table."), (
        f"refusal was {(refused['error_type'], refused['error'])!r}")
    try:
        leaked = definer_glue.get_table(DatabaseName=db, Name="over_described")["Table"]
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "EntityNotFoundException", "Entity Not Found"), (
            f"reading the refused view answered {err!r}")
    else:
        raise AssertionError(f"refused view is in the catalog: {leaked.get('Name')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
