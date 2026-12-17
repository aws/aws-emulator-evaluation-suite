"""mapping-change-registers-next-schema-version-table."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mapping-change-registers-next-schema-version-table"
GROUP = "catalog"
SERVICES = ["appflow", "glue"]

_FIELDS = ["sku", "colour", "qty"]
_CSV = "sku,colour,qty\nA-100,red,4\nB-200,blue,9\n"
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, name: str, actions: list[str]) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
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


def _catalog_role(ctx, iam, name: str, database: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    glue_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    perms = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:CreateTable",
                "glue:UpdateTable", "glue:GetPartition", "glue:GetPartitions",
                "glue:CreatePartition", "glue:BatchCreatePartition", "glue:UpdatePartition",
                "glue:BatchGetPartition", "glue:GetPartitionIndexes", "glue:CreatePartitionIndex",
                "glue:GetTableVersion", "glue:GetTableVersions", "glue:TagResource",
            ],
            "Resource": [f"{glue_arn}:catalog", f"{glue_arn}:database/{database}",
                         f"{glue_arn}:table/{database}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="catalog-writes", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-writes"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal for when a new role is assumable by a service principal.
    time.sleep(15)
    return arn


def _tasks(fields: list[str]) -> list[dict]:
    tasks = [{"sourceFields": list(fields), "connectorOperator": {"S3": "PROJECTION"},
              "taskType": "Filter", "taskProperties": {}}]
    for field in fields:
        tasks.append({
            "sourceFields": [field], "connectorOperator": {"S3": "NO_OP"},
            "destinationField": field, "taskType": "Map",
            "taskProperties": {"SOURCE_DATA_TYPE": "string", "DESTINATION_DATA_TYPE": "string"},
        })
    return tasks


def _execution_records(appflow, flow: str) -> list[dict]:
    records, kwargs = [], {"flowName": flow}
    while True:
        page = appflow.describe_flow_execution_records(**kwargs)
        records.extend(page["flowExecutions"])
        if not page.get("nextToken"):
            return records
        kwargs["nextToken"] = page["nextToken"]


def _registered_run(appflow, flow: str, execution_id: str, budget_s: float) -> dict:
    """The run's execution record once the run and its catalog registration have both finished."""
    deadline = time.monotonic() + budget_s
    while True:
        for record in _execution_records(appflow, flow):
            if record["executionId"] != execution_id or record["executionStatus"] == "InProgress":
                continue
            details = record.get("metadataCatalogDetails") or []
            if record["executionStatus"] != "Successful" or (details and all(
                    d.get("tableRegistrationOutput", {}).get("status") not in (None, "InProgress")
                    for d in details)):
                return record
        if time.monotonic() > deadline:
            raise AssertionError(f"flow run or its catalog registration did not finish in {budget_s}s")
        time.sleep(2)


def _table_names(glue, database: str) -> list[str]:
    names = []
    for page in glue.get_paginator("get_tables").paginate(DatabaseName=database):
        names.extend(t["Name"] for t in page["TableList"])
    return sorted(names)


def _flow_args(src: str, dst: str, hierarchy: list[str], fields: list[str], role_arn: str,
               database: str, prefix: str) -> dict:
    return {
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": src, "bucketPrefix": "input",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": dst, "bucketPrefix": "out", "s3OutputFormatConfig": {
                "fileType": "PARQUET", "prefixConfig": {"pathPrefixHierarchy": hierarchy}}}}}],
        "tasks": _tasks(fields),
        "metadataCatalogConfig": {"glueDataCatalog": {
            "roleArn": role_arn, "databaseName": database, "tablePrefix": prefix}},
    }


def _layout(glue, database: str) -> dict[str, tuple[str, list[str]]]:
    """Each table in ``database`` mapped to its storage location and column names."""
    layout = {}
    for name in _table_names(glue, database):
        sd = glue.get_table(DatabaseName=database, Name=name)["Table"]["StorageDescriptor"]
        layout[name] = (sd["Location"], [c["Name"] for c in sd["Columns"]])
    return layout


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Changing a flow's field mappings raises its schema version: the next run registers its
    table under the new version, the old version's table keeps its columns, and latest follows.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/flows-catalog.html
    """
    appflow = ctx.client("appflow")
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-afsv-")
    database = base.replace("-", "_").lower()
    src, dst = f"{base}-src", f"{base}-dst"

    _bucket(ctx, s3, src, ["s3:ListBucket", "s3:GetObject"])
    _bucket(ctx, s3, dst, ["s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                           "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl"])
    s3.put_object(Bucket=src, Key="input/items.csv", Body=_CSV.encode())
    role_arn = _catalog_role(ctx, iam, base, database)

    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    flow = base
    appflow.create_flow(flowName=flow, tags={"sim2real": CHECK},
                        **_flow_args(src, dst, ["SCHEMA_VERSION", "EXECUTION_ID"], _FIELDS, role_arn, database, "svpfx"))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))
    execution_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(execution_id), f"StartFlow returned execution id {execution_id!r}"
    record = _registered_run(appflow, flow, execution_id, min(600.0, ctx.time_left() - 90))
    assert record["executionStatus"] == "Successful", f"flow run ended {record['executionStatus']!r}"
    status = [d["tableRegistrationOutput"]["status"] for d in record["metadataCatalogDetails"]]
    assert status == ["Successful"], f"catalog registration reported {status!r}"
    first = execution_id
    first_latest = record["metadataCatalogDetails"][0]["tableName"]
    kept = ["sku", "qty"]
    appflow.update_flow(flowName=flow, **_flow_args(src, dst, ["SCHEMA_VERSION", "EXECUTION_ID"],
                                                    kept, role_arn, database, "svpfx"))
    version = appflow.describe_flow(flowName=flow).get("schemaVersion")
    assert version == 2, f"flow reports schema version {version!r} after its mapping changed"
    execution_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(execution_id), f"StartFlow returned execution id {execution_id!r}"
    assert execution_id != first, f"both runs returned execution id {first!r}"
    record = _registered_run(appflow, flow, execution_id, min(600.0, ctx.time_left() - 90))
    assert record["executionStatus"] == "Successful", f"flow run ended {record['executionStatus']!r}"
    status = [d["tableRegistrationOutput"]["status"] for d in record["metadataCatalogDetails"]]
    assert status == ["Successful"], f"catalog registration reported {status!r}"

    token = flow.replace("-", "")
    latest = record["metadataCatalogDetails"][0]["tableName"]
    assert latest == first_latest, f"latest table moved from {first_latest!r} to {latest!r}"
    v1 = f"svpfx_appflow_{token}_sv1_{first.replace('-', '')}"
    v2 = f"svpfx_appflow_{token}_sv2_{execution_id.replace('-', '')}"
    layout = _layout(glue, database)
    assert set(layout) == {latest, v1, v2}, (
        f"database holds tables {sorted(layout)!r}; expected {latest!r}, {v1!r} and {v2!r}"
    )
    old = (f"s3://{dst}/out/{flow}/schemaVersion_1/{first}/", _FIELDS)
    new = (f"s3://{dst}/out/{flow}/schemaVersion_2/{execution_id}/", kept)
    assert layout[v1] == old, f"first run's table now describes {layout[v1]!r}, expected {old!r}"
    assert layout[v2] == new, f"second run's table describes {layout[v2]!r}, expected {new!r}"
    assert layout[latest] == new, f"latest table describes {layout[latest]!r}, expected {new!r}"
    written = s3.list_objects_v2(Bucket=dst, Prefix=f"out/{flow}/schemaVersion_2/{execution_id}/")
    assert written.get("KeyCount", 0) >= 1, (
        f"no output object exists under the second run's location: {written.get('KeyCount')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
