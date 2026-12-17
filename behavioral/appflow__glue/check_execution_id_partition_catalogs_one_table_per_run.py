"""execution-id-partition-catalogs-one-table-per-run."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-id-partition-catalogs-one-table-per-run"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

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


def _flow_definition(source, dest, role_arn, database, prefix: str, hierarchy: list[str]):
    return {
        "triggerConfig": {"triggerType": "OnDemand"},
        "sourceFlowConfig": {"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "feed",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        "destinationFlowConfigList": [{"connectorType": "S3", "destinationConnectorProperties": {
            "S3": {"bucketName": dest, "bucketPrefix": prefix, "s3OutputFormatConfig": {
                "fileType": "JSON",
                "prefixConfig": {"prefixType": "PATH", "pathPrefixHierarchy": hierarchy},
            }}}}],
        "tasks": _mapping_tasks(_FIELDS),
        "metadataCatalogConfig": {"glueDataCatalog": {
            "roleArn": role_arn, "databaseName": database, "tablePrefix": prefix}},
    }


def _create_flows(appflow, source, dest, role_arn, database, per_run, twin, ctx) -> None:
    """The flow under test, with EXECUTION_ID in its path, and its twin without it."""
    for flow, prefix, hierarchy in ((per_run, "runs", ["SCHEMA_VERSION", "EXECUTION_ID"]),
                                    (twin, "twin", ["SCHEMA_VERSION"])):
        appflow.create_flow(flowName=flow, tags={"sim2real": CHECK},
                            **_flow_definition(source, dest, role_arn, database, prefix, hierarchy))
        ctx.on_cleanup(_teardown(lambda f=flow: appflow.delete_flow(flowName=f, forceDelete=True),
                                 "ResourceNotFoundException"))


def _successful_run(ctx, appflow, flow: str) -> tuple[str, str]:
    """The execution id and registered table name of one successful, registered run."""
    record = _run_to_registration(ctx, appflow, flow)
    assert record["executionStatus"] == "Successful", f"flow run ended {record!r}"
    details = record["metadataCatalogDetails"]
    assert len(details) == 1, f"expected one catalog detail on the run, got {details!r}"
    registration = details[0].get("tableRegistrationOutput", {})
    assert registration.get("status") == "Successful", f"table registration was {registration!r}"
    return record["executionId"], details[0].get("tableName", "")


def _colours_at(s3, location: str) -> list[str]:
    where = urlparse(location)
    body = b""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=where.netloc,
                                                              Prefix=where.path.lstrip("/")):
        for obj in page.get("Contents", []):
            body += s3.get_object(Bucket=where.netloc, Key=obj["Key"])["Body"].read()
    return sorted(json.loads(line)["colour"] for line in body.decode().splitlines() if line.strip())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """With EXECUTION_ID in the path, each run of a cataloged flow gets its own Glue table named
    <prefix>_appflow_<flow>_sv1_<execution id> over that run's output; without it, a single _sv1.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/flows-catalog.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database = ctx.unique_name("sim2real_xsvc_afrun_")
    role_arn = _catalog_role(ctx, iam, database)
    source = _appflow_bucket(ctx, s3, "afin", ["s3:ListBucket", "s3:GetObject"])
    dest = _appflow_bucket(ctx, s3, "afout", [
        "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads", "s3:GetBucketAcl", "s3:PutObjectAcl",
    ])
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    per_run = ctx.unique_name("sim2real_xsvc_runs_")
    twin = ctx.unique_name("sim2real_xsvc_twin_")
    runs = []
    for colour in ("coral", "slate"):
        s3.put_object(Bucket=source, Key="feed/rows.csv", Body=f"id,colour\n1,{colour}\n".encode())
        if not runs:
            _create_flows(appflow, source, dest, role_arn, database, per_run, twin, ctx)
        runs.append((colour, *_successful_run(ctx, appflow, per_run)))
    (_, first_id, first_latest), (_, second_id, second_latest) = runs
    assert first_id != second_id, "the two runs reported one execution id between them"
    assert first_latest == second_latest, (
        f"the runs registered different latest tables {first_latest!r} and {second_latest!r}"
    )
    _, twin_latest = _successful_run(ctx, appflow, twin)

    tables = _table_map(glue, database)
    run_tables = {f"runs_appflow_{per_run}_sv1_{eid.replace('-', '')}": (colour, eid)
                  for colour, eid, _ in runs}
    expected_runs = {first_latest, *run_tables}
    got_runs = {n for n in tables if n.startswith(f"runs_appflow_{per_run}_")}
    assert got_runs == expected_runs, (
        f"the execution-id flow has tables {sorted(got_runs)!r}, expected {sorted(expected_runs)!r}"
    )
    for name, (colour, eid) in run_tables.items():
        location = tables[name]["StorageDescriptor"]["Location"]
        assert location == f"s3://{dest}/runs/{per_run}/schemaVersion_1/{eid}", (
            f"per-run table {name!r} points at {location!r}"
        )
        held = _colours_at(s3, location)
        assert held == [colour], f"per-run table {name!r} location holds {held!r}, not [{colour!r}]"

    got_twin = {n for n in tables if n.startswith(f"twin_appflow_{twin}_")}
    assert got_twin == {twin_latest, f"twin_appflow_{twin}_sv1"}, (
        f"the flow without EXECUTION_ID has tables {sorted(got_twin)!r}"
    )
    assert set(tables) == got_runs | got_twin, f"unexpected tables {sorted(set(tables) - got_runs - got_twin)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
