"""glue-catalog-flow-without-schema-version-path-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-catalog-flow-without-schema-version-path-rejected"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

_PREFIX = "rej"
_FIELDS = ["id", "colour"]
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _definition(source: str, dest: str, *, path: list[str] | None, catalog: dict | None) -> dict:
    output = {"fileType": "JSON"}
    if path is not None:
        output["prefixConfig"] = {"prefixType": "PATH", "pathPrefixHierarchy": path}
    definition = {
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "feed",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": dest, "bucketPrefix": "landing", "s3OutputFormatConfig": output}}}],
        "tasks": _mapping_tasks(_FIELDS),
        "tags": {"sim2real": CHECK},
    }
    if catalog is not None:
        definition["metadataCatalogConfig"] = {"glueDataCatalog": catalog}
    return definition


def _flow_names(appflow) -> set[str]:
    names, token = set(), None
    while True:
        page = appflow.list_flows(**({"nextToken": token} if token else {}))
        names.update(f["flowName"] for f in page.get("flows", []))
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFlow refuses a Glue Data Catalog configuration whose S3 path omits SCHEMA_VERSION, and
    nothing is created; the same flow with SCHEMA_VERSION in the path is accepted and catalogs.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/flows-catalog.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database = ctx.unique_name("sim2real_xsvc_afrej_")
    role_arn = _catalog_role(ctx, iam, database)
    source = _appflow_bucket(ctx, s3, "afin", ["s3:ListBucket", "s3:GetObject"])
    dest = _appflow_bucket(ctx, s3, "afout", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    s3.put_object(Bucket=source, Key="feed/rows.csv", Body=b"id,colour\n3,ochre\n")
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    catalog = {"roleArn": role_arn, "databaseName": database, "tablePrefix": _PREFIX}

    # Control: the same S3 destination without a catalog configuration needs no path prefix.
    uncataloged = ctx.unique_name("sim2real_xsvc_nocat_")
    appflow.create_flow(flowName=uncataloged, **_definition(source, dest, path=None, catalog=None))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=uncataloged, forceDelete=True),
                             "ResourceNotFoundException"))

    flow = ctx.unique_name("sim2real_xsvc_rej_")
    code, message = _refusal(lambda: appflow.create_flow(
        flowName=flow, **_definition(source, dest, path=None, catalog=catalog)))
    assert code == "ValidationException", f"refused with {code!r}: {message!r}"
    assert message == (
        "Create Flow request failed: [SCHEMA_VERSION must be selected if Glue Data Catalog config "
        "is present: SCHEMA_VERSION must be present in the pathPrefixHierarchy]"
    ), f"refusal message was {message!r}"

    gone_code, gone_message = _refusal(lambda: appflow.describe_flow(flowName=flow))
    assert gone_code == "ResourceNotFoundException", f"DescribeFlow of the refused flow gave {gone_code!r}"
    assert gone_message == f"There is no flow with the name {flow}", f"message was {gone_message!r}"
    names = _flow_names(appflow)
    assert flow not in names and uncataloged in names, (
        f"ListFlows has refused flow: {flow in names}, control flow: {uncataloged in names}"
    )
    assert _table_map(glue, database) == {}, "the refused flow left tables in the Glue database"

    appflow.create_flow(flowName=flow, **_definition(source, dest, path=["SCHEMA_VERSION"],
                                                     catalog=catalog))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))
    described = appflow.describe_flow(flowName=flow)
    assert described.get("metadataCatalogConfig", {}).get("glueDataCatalog", {}).get(
        "databaseName") == database, f"accepted flow catalogs into {described.get('metadataCatalogConfig')!r}"
    record = _run_to_registration(ctx, appflow, flow)
    assert record["executionStatus"] == "Successful", f"accepted flow's run ended {record!r}"
    registered = record["metadataCatalogDetails"][0]
    assert registered.get("tableRegistrationOutput", {}).get("status") == "Successful", (
        f"accepted flow's registration was {registered!r}"
    )
    tables = set(_table_map(glue, database))
    assert tables == {registered.get("tableName"), f"{_PREFIX}_appflow_{flow}_sv1"}, (
        f"after the accepted run the database holds {sorted(tables)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
