"""cataloged-flow-run-registers-latest-table-named-with-creation-epoch."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cataloged-flow-run-registers-latest-table-named-with-creation-epoch"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

_PREFIX = "lat"
_FIELDS = ["id", "colour"]
_ROWS = "id,colour\n7,amber\n8,teal\n"
_CLOCK_SLACK_S = 60
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _catalog_role(ctx, iam, database: str) -> str:
    """A role AppFlow assumes to write tables into ``database`` and nowhere else."""
    name = ctx.unique_name("sim2real-xsvc-afglue-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "glue:GetDatabase", "glue:GetDatabases", "glue:UpdateDatabase",
                "glue:GetTable", "glue:GetTables", "glue:CreateTable", "glue:UpdateTable",
                "glue:GetTableVersion", "glue:GetTableVersions", "glue:GetPartition",
                "glue:GetPartitions", "glue:CreatePartition", "glue:BatchCreatePartition",
                "glue:UpdatePartition", "glue:BatchGetPartition", "glue:BatchUpdatePartition",
                "glue:GetPartitionIndexes", "glue:CreatePartitionIndex",
            ],
            "Resource": [f"{base}:catalog", f"{base}:database/{database}",
                         f"{base}:table/{database}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="catalog-writer", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-writer"), "NoSuchEntity"))
    return arn


def _drain_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _appflow_bucket(ctx, s3, role: str, actions: list[str]) -> str:
    """A bucket whose policy lets AppFlow, on behalf of this account only, use it as ``role``."""
    name = ctx.unique_name(f"sim2real-xsvc-{role}-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": actions,
            "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
    return name


def _mapping_tasks(fields: list[str]) -> list[dict]:
    tasks = [{"sourceFields": list(fields), "connectorOperator": {"S3": "PROJECTION"},
              "taskType": "Filter"}]
    for field in fields:
        tasks.append({
            "sourceFields": [field], "connectorOperator": {"S3": "NO_OP"},
            "destinationField": field, "taskType": "Map",
            "taskProperties": {"SOURCE_DATA_TYPE": "string", "DESTINATION_DATA_TYPE": "string"},
        })
    return tasks


def _run_to_registration(ctx, appflow, flow: str) -> dict:
    """Start one run and poll its record until the run and its catalog registration both end."""
    execution_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(execution_id), f"StartFlow returned execution id {execution_id!r}, not a UUID"
    budget = min(420.0, (ctx.time_left() or 480.0) - 60.0)
    deadline = time.monotonic() + budget
    last = None
    while time.monotonic() < deadline:
        for record in appflow.describe_flow_execution_records(flowName=flow)["flowExecutions"]:
            if record["executionId"] != execution_id:
                continue
            last = record
            if record["executionStatus"] in ("Error", "Canceled"):
                return record
            details = record.get("metadataCatalogDetails") or []
            if record["executionStatus"] == "Successful" and details and all(
                d.get("tableRegistrationOutput", {}).get("status") in ("Successful", "Error")
                for d in details
            ):
                return record
        time.sleep(2)
    raise AssertionError(f"run of {flow} and its catalog registration did not finish in "
                         f"{budget:.0f}s; last record {last!r}")


def _table_map(glue, database: str) -> dict:
    found = {}
    for page in glue.get_paginator("get_tables").paginate(DatabaseName=database):
        for table in page["TableList"]:
            found[table["Name"]] = table
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A cataloged flow's run registers <prefix>_appflow_<flow>_<epoch>_latest in Glue, the epoch
    being when the table was created, with the mapped columns over the S3 path holding the rows.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/flows-catalog.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database = ctx.unique_name("sim2real_xsvc_afcat_")
    role_arn = _catalog_role(ctx, iam, database)
    source = _appflow_bucket(ctx, s3, "afin", ["s3:ListBucket", "s3:GetObject"])
    dest = _appflow_bucket(ctx, s3, "afout", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=source, Key="feed/rows.csv", Body=_ROWS.encode())

    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    flow = ctx.unique_name("sim2real_xsvc_cat_")
    appflow.create_flow(
        flowName=flow,
        triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "feed",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": dest, "bucketPrefix": "landing", "s3OutputFormatConfig": {
                "fileType": "JSON",
                "prefixConfig": {"prefixType": "PATH", "pathPrefixHierarchy": ["SCHEMA_VERSION"]},
            }}}}],
        tasks=_mapping_tasks(_FIELDS),
        metadataCatalogConfig={"glueDataCatalog": {
            "roleArn": role_arn, "databaseName": database, "tablePrefix": _PREFIX}},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))

    started = time.time()
    record = _run_to_registration(ctx, appflow, flow)
    finished = time.time()
    assert record["executionStatus"] == "Successful", f"flow run ended {record!r}"
    details = record["metadataCatalogDetails"]
    assert len(details) == 1, f"expected one catalog detail on the run, got {details!r}"
    detail = details[0]
    registration = detail.get("tableRegistrationOutput", {})
    assert registration.get("status") == "Successful", f"table registration was {registration!r}"

    latest_name = detail.get("tableName", "")
    shape = re.fullmatch(rf"{_PREFIX}_appflow_{flow}_(\d+)_latest", latest_name)
    assert shape, f"run reported table {latest_name!r}, not {_PREFIX}_appflow_{flow}_<epoch>_latest"
    epoch = int(shape.group(1))
    assert started - _CLOCK_SLACK_S <= epoch <= finished + _CLOCK_SLACK_S, (
        f"name epoch {epoch} is outside the run's window {started:.0f}..{finished:.0f}"
    )

    tables = _table_map(glue, database)
    schema_table = f"{_PREFIX}_appflow_{flow}_sv1"
    assert set(tables) == {latest_name, schema_table}, (
        f"Glue database holds {sorted(tables)!r}, expected the latest and schema-version tables"
    )
    latest = glue.get_table(DatabaseName=database, Name=latest_name)["Table"]
    created = latest["CreateTime"].timestamp()
    assert abs(created - epoch) <= _CLOCK_SLACK_S, (
        f"Glue CreateTime {created:.0f} is not the epoch {epoch} the table is named with"
    )
    columns = [c["Name"] for c in latest["StorageDescriptor"]["Columns"]]
    assert columns == _FIELDS, f"latest table columns were {columns!r}, expected {_FIELDS!r}"
    location = latest["StorageDescriptor"]["Location"]
    expected_location = f"s3://{dest}/landing/{flow}/schemaVersion_1"
    assert location == expected_location, f"latest table Location was {location!r}"
    params = latest.get("Parameters", {})
    assert params.get("appflowName") == flow, f"appflowName parameter was {params.get('appflowName')!r}"
    assert params.get("classification") == "JSON", (
        f"classification parameter was {params.get('classification')!r}, expected 'JSON'"
    )

    where = urlparse(location)
    body = b""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=where.netloc,
                                                              Prefix=where.path.lstrip("/")):
        for obj in page.get("Contents", []):
            body += s3.get_object(Bucket=where.netloc, Key=obj["Key"])["Body"].read()
    rows = sorted(json.loads(line)["colour"] for line in body.decode().splitlines() if line.strip())
    assert rows == ["amber", "teal"], f"the table's location holds rows {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
