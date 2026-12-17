"""field-mapping-change-advances-catalog-schema-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "field-mapping-change-advances-catalog-schema-version"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

_FIELDS = {"order_id": "string", "region_code": "string", "amount": "string"}
# AppFlow mints a run's execution ID as a lowercase hyphenated UUID.
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GLUE_ACTIONS = [
    "glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
    "glue:CreateTable", "glue:UpdateTable", "glue:DeleteTable", "glue:BatchDeleteTable",
    "glue:GetTableVersion", "glue:GetTableVersions", "glue:DeleteTableVersion",
    "glue:BatchDeleteTableVersion", "glue:GetPartition", "glue:GetPartitions",
    "glue:BatchGetPartition", "glue:CreatePartition", "glue:BatchCreatePartition",
    "glue:UpdatePartition", "glue:BatchUpdatePartition", "glue:DeletePartition",
    "glue:BatchDeletePartition", "glue:GetPartitionIndexes", "glue:CreatePartitionIndex",
    "glue:DeletePartitionIndex", "glue:TagResource", "glue:UntagResource",
]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3, label: str, actions: list[str]) -> str:
    """A private bucket whose policy lets AppFlow, acting for this account only, use ``actions``."""
    name = ctx.unique_name(f"sim2real-xsvc-afc-{label}-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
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


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


def _catalog_role(ctx, iam, database: str) -> str:
    """A role AppFlow assumes for this account, allowed the Data Catalog calls on one database."""
    name = ctx.unique_name("sim2real-xsvc-afc-role-")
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
    scope = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": _GLUE_ACTIONS,
            "Resource": [f"{scope}:catalog", f"{scope}:database/{database}",
                         f"{scope}:table/{database}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="catalog", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog"),
                             "NoSuchEntity"))
    return arn


def _estate(ctx, s3, iam, glue) -> tuple[str, str, str, str]:
    """The database, catalog role, source bucket and destination bucket a cataloging flow uses."""
    database = ctx.unique_name("sim2real_xsvc_afc_db_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    role_arn = _catalog_role(ctx, iam, database)
    src = _bucket(ctx, s3, "src", ["s3:GetObject", "s3:ListBucket"])
    dst = _bucket(ctx, s3, "dst", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    return database, role_arn, src, dst


def _tasks(fields: dict[str, str]) -> list[dict]:
    """A projection of ``fields`` and one Map per field, typed as the dict says."""
    tasks = [{
        "sourceFields": list(fields),
        "connectorOperator": {"S3": "PROJECTION"},
        "taskType": "Filter",
    }]
    for field, dtype in fields.items():
        tasks.append({
            "sourceFields": [field],
            "connectorOperator": {"S3": "NO_OP"},
            "destinationField": field,
            "taskType": "Map",
            "taskProperties": {"DESTINATION_DATA_TYPE": dtype, "SOURCE_DATA_TYPE": "string"},
        })
    return tasks


def _definition(src: str, dst: str, role_arn: str, database: str, prefix: str,
                hierarchy: list[str], fields: dict[str, str]) -> dict:
    """An on-demand S3-to-S3 CSV flow that catalogs its output in ``database``."""
    prefix_config = {"prefixType": "PATH", "pathPrefixHierarchy": hierarchy}
    return {
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {
            "connectorType": "S3",
            "sourceConnectorProperties": {"S3": {
                "bucketName": src, "bucketPrefix": "in",
                "s3InputFormatConfig": {"s3InputFileType": "CSV"},
            }},
        },
        "destinationFlowConfigList": [{
            "connectorType": "S3",
            "destinationConnectorProperties": {"S3": {
                "bucketName": dst, "bucketPrefix": "out",
                "s3OutputFormatConfig": {
                    "fileType": "CSV",
                    "aggregationConfig": {"aggregationType": "SingleFile"},
                    "prefixConfig": prefix_config,
                },
            }},
        }],
        "tasks": _tasks(fields),
        "metadataCatalogConfig": {"glueDataCatalog": {
            "roleArn": role_arn, "databaseName": database, "tablePrefix": prefix,
        }},
    }


def _create_flow(appflow, flow: str, definition: dict) -> None:
    for attempt in range(8):
        try:
            appflow.create_flow(flowName=flow, tags={"sim2real": CHECK}, **definition)
            return
        except ClientError as exc:
            # A new role's trust policy reaches AppFlow a few seconds after CreateRole returns.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7 \
                    or "role" not in exc.response["Error"]["Message"].lower():
                raise
            time.sleep(min(2 ** attempt, 15))


def _run_to_end(ctx, appflow, flow: str, execution_id: str) -> dict:
    deadline = time.monotonic() + min(240.0, ctx.time_left() - 60.0)
    last = None
    while time.monotonic() < deadline:
        pages = appflow.describe_flow_execution_records(flowName=flow)["flowExecutions"]
        last = next((r for r in pages if r["executionId"] == execution_id), last)
        if last and last["executionStatus"] in ("Successful", "Error", "CancelStarted", "Canceled"):
            return last
        time.sleep(2)
    raise AssertionError(f"run of {flow} never ended; last record {last!r}")


def _registration(ctx, appflow, flow: str, execution_id: str) -> dict:
    """The run's execution record once its Data Catalog registration is no longer in progress."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 60.0)
    while True:
        pages = appflow.describe_flow_execution_records(flowName=flow)["flowExecutions"]
        record = next(r for r in pages if r["executionId"] == execution_id)
        details = record.get("metadataCatalogDetails") or []
        settled = details and all(
            d.get("tableRegistrationOutput", {}).get("status") != "InProgress" for d in details)
        if settled or time.monotonic() > deadline:
            return record
        time.sleep(2)


def _await_table(ctx, glue, database: str, name: str) -> dict:
    """Poll GetTables until ``name`` is listed; AppFlow registers tables as the run finishes."""
    deadline = time.monotonic() + min(180.0, ctx.time_left() - 60.0)
    seen: list[str] = []
    while True:
        pages = glue.get_paginator("get_tables").paginate(DatabaseName=database)
        tables = {t["Name"]: t for page in pages for t in page["TableList"]}
        if name in tables:
            return tables[name]
        seen = sorted(tables)
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} never appeared; database held {seen!r}")
        time.sleep(2)


def _tables(glue, database: str) -> dict:
    pages = glue.get_paginator("get_tables").paginate(DatabaseName=database)
    return {t["Name"]: t for page in pages for t in page["TableList"]}


def _settled(ctx, read, done, what: str):
    """Poll ``read()`` until ``done(value)``; AppFlow writes its catalog tables as the run ends."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 60.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Changing a cataloging flow's field mapping advances its schema version: the next run adds
    a version-2 table and keeps version 1's, while one latest table follows the newest run.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database, role_arn, src, dst = _estate(ctx, s3, iam, glue)
    s3.put_object(Bucket=src, Key="in/orders.csv",
                  Body=b"order_id,region_code,amount\nB7,north,3\n")
    flow = ctx.unique_name("sim2real-xsvc-afc-")
    prefix = "bump"
    stem = f"{prefix}_appflow_{flow.replace('-', '')}"
    _create_flow(appflow, flow, _definition(src, dst, role_arn, database, prefix,
                                             ["SCHEMA_VERSION"], _FIELDS))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))

    first_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(first_id), (
        f"StartFlow returned an execution ID of another shape: {first_id!r}"
    )
    first = _run_to_end(ctx, appflow, flow, first_id)
    assert first["executionStatus"] == "Successful", f"the first run ended as {first!r}"
    first = _registration(ctx, appflow, flow, first["executionId"])
    details = first.get("metadataCatalogDetails")
    assert [(d["catalogType"], d["tableRegistrationOutput"]["status"]) for d in details or []] == [
        ("GLUE", "Successful")], f"the first run reported catalog registration {details!r}"
    _await_table(ctx, glue, database, f"{stem}_sv1")
    latest = _settled(ctx, lambda: [n for n in _tables(glue, database) if n.endswith("_latest")],
                      lambda names: len(names) >= 1, "the latest table")
    assert len(latest) == 1, f"after one run the database held {latest!r} latest tables"
    # The latest table carries a Unix epoch-seconds stamp between the flow name and "_latest".
    stamp = latest[0][len(stem) + 1:-len("_latest")]
    assert latest[0].startswith(f"{stem}_") and re.fullmatch(r"[1-9][0-9]{9}", stamp), (
        f"latest table {latest[0]!r} carries no epoch-seconds stamp"
    )

    # Drop one mapped field: a field-mapping change.
    narrowed = {"order_id": "string", "amount": "string"}
    appflow.update_flow(flowName=flow, **_definition(src, dst, role_arn, database, prefix,
                                                     ["SCHEMA_VERSION"], narrowed))
    version = appflow.describe_flow(flowName=flow)["schemaVersion"]
    assert version == 2, f"after the mapping change schemaVersion was {version!r}, expected 2"

    second_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(second_id) and second_id != first_id, (
        f"the second StartFlow returned execution ID {second_id!r}, not a new UUID"
    )
    second = _run_to_end(ctx, appflow, flow, second_id)
    assert second["executionStatus"] == "Successful", f"the second run ended as {second!r}"
    second = _registration(ctx, appflow, flow, second["executionId"])
    details = second.get("metadataCatalogDetails")
    assert [(d["catalogType"], d["tableRegistrationOutput"]["status"]) for d in details or []] == [
        ("GLUE", "Successful")], f"the second run reported catalog registration {details!r}"
    v2 = _await_table(ctx, glue, database, f"{stem}_sv2")
    v2_cols = [c["Name"] for c in v2["StorageDescriptor"]["Columns"]]
    assert v2_cols == list(narrowed), f"version-2 table columns were {v2_cols!r}"
    assert v2["StorageDescriptor"]["Location"] == f"s3://{dst}/out/{flow}/schemaVersion_2", (
        f"version-2 table location was {v2['StorageDescriptor']['Location']!r}"
    )

    tables = _settled(
        ctx, lambda: _tables(glue, database),
        lambda t: t.get(latest[0], {}).get("StorageDescriptor", {}).get("Location")
        == v2["StorageDescriptor"]["Location"],
        "the latest table's location",
    )
    kept = [c["Name"] for c in tables[f"{stem}_sv1"]["StorageDescriptor"]["Columns"]]
    assert kept == list(_FIELDS), f"version-1 table columns became {kept!r}"
    now_latest = [n for n in tables if n.endswith("_latest")]
    assert now_latest == latest, f"latest tables after the second run: {now_latest!r}"
    follow = tables[latest[0]]["StorageDescriptor"]
    assert ([c["Name"] for c in follow["Columns"]], follow["Location"]) == (
        list(narrowed), v2["StorageDescriptor"]["Location"]), (
        f"latest table did not follow the newest run: {follow!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
