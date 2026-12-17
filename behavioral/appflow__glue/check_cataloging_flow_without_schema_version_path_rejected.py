"""cataloging-flow-without-schema-version-path-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cataloging-flow-without-schema-version-path-rejected"
GROUP = "data-catalog"
SERVICES = ["appflow", "glue"]

_FIELDS = {"order_id": "string", "region_code": "string", "amount": "string"}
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
    prefix_config: dict = {"prefixType": "PATH"}
    if hierarchy:
        prefix_config["pathPrefixHierarchy"] = hierarchy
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


def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlow refuses a Data Catalog configuration whose S3 path hierarchy omits the schema
    version, creating no flow; the same request with the schema version in the path succeeds.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    appflow = ctx.client("appflow")

    database, role_arn, src, dst = _estate(ctx, s3, iam, glue)
    s3.put_object(Bucket=src, Key="in/orders.csv", Body=b"order_id,region_code,amount\nC3,south,9\n")

    control = ctx.unique_name("sim2real-xsvc-afc-")
    _create_flow(appflow, control, _definition(src, dst, role_arn, database, "ctl",
                                                ["SCHEMA_VERSION"], _FIELDS))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=control, forceDelete=True),
                             "ResourceNotFoundException"))

    refused = ctx.unique_name("sim2real-xsvc-afc-")
    code, message = _refusal(lambda: appflow.create_flow(
        flowName=refused, tags={"sim2real": CHECK},
        **_definition(src, dst, role_arn, database, "neg", [], _FIELDS)))
    assert code == "ValidationException", f"refusal code was {code!r}"
    assert message == (
        "Create Flow request failed: [SCHEMA_VERSION must be selected if Glue Data Catalog config "
        "is present: SCHEMA_VERSION must be present in the pathPrefixHierarchy]"
    ), f"refusal message was {message!r}"

    # The refused request left no flow behind under its name.
    code, message = _refusal(lambda: appflow.describe_flow(flowName=refused))
    assert code == "ResourceNotFoundException", f"the refused flow answered {code!r}"
    assert refused in message, "the not-found message does not name the refused flow"

    # The identical request with SCHEMA_VERSION restored to the path is accepted.
    appflow.create_flow(flowName=refused, tags={"sim2real": CHECK},
                        **_definition(src, dst, role_arn, database, "neg", ["SCHEMA_VERSION"],
                                      _FIELDS))
    ctx.on_cleanup(_teardown(lambda: appflow.delete_flow(flowName=refused, forceDelete=True),
                             "ResourceNotFoundException"))
    names: set[str] = set()
    token = None
    while True:
        page = appflow.list_flows(**({"nextToken": token} if token else {}))
        names |= {f["flowName"] for f in page["flows"]}
        token = page.get("nextToken")
        if not token:
            break
    assert {control, refused} <= names, f"listed flows lacked the accepted ones: {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
