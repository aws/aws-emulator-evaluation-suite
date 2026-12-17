"""lambda-catalog-table-metadata-columns-carry-name-and-type."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

import pyarrow as pa
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-catalog-table-metadata-columns-carry-name-and-type"
GROUP = "federated-catalog"
SERVICES = ["athena", "lambda"]

_SCHEMA_NAME = "inventory"
_TABLE_NAME = "parts"
_FIELDS = [("part_id", pa.int64()), ("title", pa.string()), ("weight", pa.float64()),
           ("in_stock", pa.bool_())]

_HANDLER = '''
import json

SCHEMA = "__SCHEMA__"
DB = "__DB__"
TABLE = "__TABLE__"


def handler(event, context):
    kind = event.get("@type")
    catalog = event.get("catalogName")
    # The reader takes each response's fields in a fixed order, type discriminator first.
    if kind == "PingRequest":
        return {"@type": "PingResponse", "catalogName": catalog, "queryId": event.get("queryId"),
                "sourceType": "sim2real", "capabilities": 23, "serDeVersion": 2}
    if kind == "ListTablesRequest":
        return {"@type": "ListTablesResponse",
                "tables": [{"schemaName": DB, "tableName": TABLE}],
                "catalogName": catalog, "nextToken": None}
    if kind == "GetTableRequest" and event["tableName"] == {"schemaName": DB, "tableName": TABLE}:
        return {"@type": "GetTableResponse", "catalogName": catalog,
                "tableName": event["tableName"], "schema": SCHEMA,
                "partitionColumns": []}
    raise ValueError("unknown request " + json.dumps(kind))
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(schema_b64: str) -> bytes:
    source = (_HANDLER.replace("__SCHEMA__", schema_b64).replace("__DB__", _SCHEMA_NAME)
              .replace("__TABLE__", _TABLE_NAME))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", source)
    return buf.getvalue()


def _function(ctx, lam, name: str, role_arn: str, code: bytes) -> str:
    """Create the function, retrying while Lambda cannot yet assume the new role."""
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="connector.handler", Code={"ZipFile": code}, Timeout=30,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetTableMetadata on a Lambda-backed catalog returns the table the function describes, with
    one Columns entry per schema field, each carrying the field's Name and its Athena Type.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/federated-queries.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    athena = ctx.client("athena")
    role = ctx.unique_name("sim2real-xsvc-fedcat-")
    function = ctx.unique_name("sim2real-xsvc-fedcat-fn-")
    catalog = ctx.unique_name("sim2real_xsvc_fedcat_").replace("-", "_").lower()

    schema = pa.schema([pa.field(n, t) for n, t in _FIELDS])
    schema_b64 = base64.b64encode(schema.serialize().to_pybytes()).decode()

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    function_arn = _function(ctx, lam, function, role_arn, _package(schema_b64))

    athena.create_data_catalog(
        Name=catalog, Type="LAMBDA", Parameters={"function": function_arn},
        Description=f"sim2real {CHECK}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda c=catalog: athena.delete_data_catalog(Name=c),
                             "InvalidRequestException"))

    meta = athena.get_table_metadata(
        CatalogName=catalog, DatabaseName=_SCHEMA_NAME, TableName=_TABLE_NAME
    )["TableMetadata"]
    assert meta["Name"] == _TABLE_NAME, f"GetTableMetadata named the table {meta['Name']!r}"
    columns = meta["Columns"]
    assert all(set(c) >= {"Name", "Type"} for c in columns), (
        f"a Columns entry lacks Name or Type: {columns!r}"
    )
    got = [(c["Name"], c["Type"]) for c in columns]
    assert got == [("part_id", "bigint"), ("title", "varchar"), ("weight", "double"),
                   ("in_stock", "boolean")], f"GetTableMetadata returned the columns {got!r}"
    assert meta.get("PartitionKeys", []) == [], (
        f"a table described with no partition columns reported {meta.get('PartitionKeys')!r}"
    )

    listed = []
    for page in athena.get_paginator("list_table_metadata").paginate(
        CatalogName=catalog, DatabaseName=_SCHEMA_NAME
    ):
        listed += [t["Name"] for t in page["TableMetadataList"]]
    assert listed == [_TABLE_NAME], f"ListTableMetadata on the catalog listed {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
