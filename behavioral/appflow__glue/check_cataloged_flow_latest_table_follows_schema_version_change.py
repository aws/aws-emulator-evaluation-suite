"""cataloged-flow-latest-table-follows-schema-version-change."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cataloged-flow-latest-table-follows-schema-version-change"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

_PREFIX = "evo"
_FIRST = ["id", "colour"]
_SECOND = ["id", "colour", "size"]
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


def _flow_definition(source: str, dest: str, role_arn: str, database: str, fields: list[str]):
    return {
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "feed",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": dest, "bucketPrefix": "landing", "s3OutputFormatConfig": {
                "fileType": "JSON",
                "prefixConfig": {"prefixType": "PATH", "pathPrefixHierarchy": ["SCHEMA_VERSION"]},
            }}}}],
        "tasks": _mapping_tasks(fields),
        "metadataCatalogConfig": {"glueDataCatalog": {
            "roleArn": role_arn, "databaseName": database, "tablePrefix": _PREFIX}},
    }


def _registered_table(record: dict) -> str:
    assert record["executionStatus"] == "Successful", f"flow run ended {record!r}"
    details = record["metadataCatalogDetails"]
    assert len(details) == 1, f"expected one catalog detail on the run, got {details!r}"
    registration = details[0].get("tableRegistrationOutput", {})
    assert registration.get("status") == "Successful", f"table registration was {registration!r}"
    return details[0].get("tableName", "")


def _version_ids(glue, database: str, table: str) -> list[str]:
    ids = []
    for page in glue.get_paginator("get_table_versions").paginate(DatabaseName=database,
                                                                   TableName=table):
        ids.extend(v["VersionId"] for v in page["TableVersions"])
    return sorted(ids, key=int)


def _shape(table: dict) -> tuple[list[str], str]:
    sd = table["StorageDescriptor"]
    return [c["Name"] for c in sd["Columns"]], sd["Location"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A flow keeps one _latest Glue table across runs: an unchanged re-run leaves it at its first
    version, and a mapping change rewrites it to schema version 2 while _sv1 keeps the old columns.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/flows-catalog.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database = ctx.unique_name("sim2real_xsvc_afevo_")
    role_arn = _catalog_role(ctx, iam, database)
    source = _appflow_bucket(ctx, s3, "afin", ["s3:ListBucket", "s3:GetObject"])
    dest = _appflow_bucket(ctx, s3, "afout", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=source, Key="feed/rows.csv", Body=b"id,colour\n1,plum\n")

    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    flow = ctx.unique_name("sim2real_xsvc_evo_")
    appflow.create_flow(flowName=flow, tags={"sim2real": CHECK},
                        **_flow_definition(source, dest, role_arn, database, _FIRST))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))
    v1_path = f"s3://{dest}/landing/{flow}/schemaVersion_1"
    v2_path = f"s3://{dest}/landing/{flow}/schemaVersion_2"
    sv1 = f"{_PREFIX}_appflow_{flow}_sv1"
    sv2 = f"{_PREFIX}_appflow_{flow}_sv2"

    latest = _registered_table(_run_to_registration(ctx, appflow, flow))
    assert latest.startswith(f"{_PREFIX}_appflow_{flow}_") and latest.endswith("_latest"), (
        f"first run registered {latest!r}"
    )
    first = glue.get_table(DatabaseName=database, Name=latest)["Table"]
    assert _shape(first) == (_FIRST, v1_path), f"latest after run 1 was {_shape(first)!r}"

    again = _registered_table(_run_to_registration(ctx, appflow, flow))
    assert again == latest, f"an unchanged re-run registered {again!r}, not the same {latest!r}"
    assert set(_table_map(glue, database)) == {latest, sv1}, (
        f"after the re-run the database holds {sorted(_table_map(glue, database))!r}"
    )
    versions = _version_ids(glue, database, latest)
    assert versions == ["0"], f"an unchanged re-run left latest table versions {versions!r}"

    s3.put_object(Bucket=source, Key="feed/rows.csv", Body=b"id,colour,size\n1,plum,xl\n")
    appflow.update_flow(flowName=flow, **_flow_definition(source, dest, role_arn, database, _SECOND))
    schema_version = appflow.describe_flow(flowName=flow).get("schemaVersion")
    assert schema_version == 2, f"adding a mapped field left schemaVersion {schema_version!r}"

    third = _registered_table(_run_to_registration(ctx, appflow, flow))
    assert third == latest, f"the run after the change registered {third!r}, not {latest!r}"
    tables = _table_map(glue, database)
    assert set(tables) == {latest, sv1, sv2}, f"after the change the database holds {sorted(tables)!r}"
    assert _shape(tables[latest]) == (_SECOND, v2_path), (
        f"latest after the change was {_shape(tables[latest])!r}"
    )
    assert _shape(tables[sv2]) == (_SECOND, v2_path), f"{sv2} was {_shape(tables[sv2])!r}"
    assert _shape(tables[sv1]) == (_FIRST, v1_path), f"{sv1} changed to {_shape(tables[sv1])!r}"
    versions = _version_ids(glue, database, latest)
    assert versions == ["0", "1"], f"latest table versions after the change were {versions!r}"
    old = glue.get_table_version(DatabaseName=database, TableName=latest, VersionId="0")
    assert _shape(old["TableVersion"]["Table"]) == (_FIRST, v1_path), (
        f"version 0 of the latest table now reads {_shape(old['TableVersion']['Table'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
