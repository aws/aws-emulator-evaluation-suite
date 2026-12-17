"""cataloging-flow-run-registers-schema-version-table."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cataloging-flow-run-registers-schema-version-table"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A cataloging flow run writes a schema-version table into the caller's own Data Catalog
    database, named from the prefix and flow name, holding the mapped columns and the S3 location
    the run wrote its rows to.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database, role_arn, src, dst = _estate(ctx, s3, iam, glue)
    marker = ctx.unique_name("m")
    s3.put_object(Bucket=src, Key="in/orders.csv",
                  Body=f"order_id,region_code,amount\n{marker},west,12\n".encode())

    flow = ctx.unique_name("sim2real-xsvc-afc-")
    prefix = "pfx"
    _create_flow(appflow, flow, _definition(src, dst, role_arn, database, prefix,
                                             ["SCHEMA_VERSION"], _FIELDS))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))
    version = appflow.describe_flow(flowName=flow)["schemaVersion"]
    assert version == 1, f"a new flow reported schemaVersion {version!r}, expected 1"

    execution_id = appflow.start_flow(flowName=flow)["executionId"]
    assert _EXECUTION_ID.fullmatch(execution_id), (
        f"StartFlow returned an execution ID of another shape: {execution_id!r}"
    )
    record = _run_to_end(ctx, appflow, flow, execution_id)
    assert record["executionStatus"] == "Successful", f"the run ended as {record!r}"
    record = _registration(ctx, appflow, flow, execution_id)
    details = record.get("metadataCatalogDetails")
    assert [(d["catalogType"], d["tableRegistrationOutput"]["status"]) for d in details] == [
        ("GLUE", "Successful")], f"the run reported catalog registration {details!r}"

    # Glue table names drop the hyphens a flow name may carry.
    expected = f"{prefix}_appflow_{flow.replace('-', '')}_sv{version}"
    table = _await_table(ctx, glue, database, expected)
    assert table["DatabaseName"] == database and table["CatalogId"] == ctx.account, (
        f"table {expected!r} sits in database {table['DatabaseName']!r}, catalog of another shape"
    )
    columns = [(c["Name"], c["Type"]) for c in table["StorageDescriptor"]["Columns"]]
    assert columns == list(_FIELDS.items()), f"table columns were {columns!r}"
    params = table.get("Parameters", {})
    assert (params.get("appflowName"), params.get("createdBy"), params.get("classification")) == (
        flow, "appflow.amazonaws.com", "CSV"), f"table parameters were {params!r}"
    location = table["StorageDescriptor"]["Location"]
    assert location == f"s3://{dst}/out/{flow}/schemaVersion_{version}", (
        f"table location was {location!r}"
    )

    # The location is where the run's rows really are.
    parsed = urlparse(location)
    key = parsed.path.lstrip("/")
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=parsed.netloc, Prefix=key) for o in page.get("Contents", [])]
    assert len(keys) == 1 and keys[0].startswith(key), f"objects at the table location: {keys!r}"
    body = s3.get_object(Bucket=dst, Key=keys[0])["Body"].read().decode()
    assert marker in body, f"the object under the table location held {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
