"""lambda-catalog-table-the-connector-does-not-describe-is-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

import pyarrow as pa
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-catalog-table-the-connector-does-not-describe-is-rejected"
GROUP = "federated-catalog"
SERVICES = ["athena", "lambda"]

_DB = "warehouse"
_KNOWN = "shelves"
_LATER = "bins"

_SOURCE = '''
import json
import os


def handler(event, context):
    kind = event.get("@type")
    catalog = event.get("catalogName")
    tables = json.loads(os.environ["SERVED_TABLES"])
    # Response fields are read in a fixed order, the type discriminator first.
    if kind == "PingRequest":
        return {"@type": "PingResponse", "catalogName": catalog, "queryId": event.get("queryId"),
                "sourceType": "sim2real", "capabilities": 23, "serDeVersion": 2}
    if kind == "ListTablesRequest":
        names = [{"schemaName": event["schemaName"], "tableName": t} for t in sorted(tables)]
        return {"@type": "ListTablesResponse", "tables": names, "catalogName": catalog,
                "nextToken": None}
    if kind == "GetTableRequest":
        wanted = event["tableName"]
        if wanted["tableName"] not in tables:
            raise LookupError("no table " + wanted["schemaName"] + "." + wanted["tableName"])
        return {"@type": "GetTableResponse", "catalogName": catalog, "tableName": wanted,
                "schema": os.environ["ARROW_SCHEMA"], "partitionColumns": []}
    raise ValueError("unsupported request " + str(kind))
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("catalog_fn.py", _SOURCE)
    return buf.getvalue()


def _env(schema_b64: str, tables: list) -> dict:
    return {"Variables": {"ARROW_SCHEMA": schema_b64, "SERVED_TABLES": json.dumps(tables)}}


def _listed(athena, catalog: str) -> list:
    names = []
    for page in athena.get_paginator("list_table_metadata").paginate(
        CatalogName=catalog, DatabaseName=_DB
    ):
        names += [t["Name"] for t in page["TableMetadataList"]]
    return names


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetTableMetadata on a Lambda catalog for a table its function does not describe fails with
    MetadataException carrying the function's error; once the function serves it, the same call works.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/federated-queries.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    athena = ctx.client("athena")
    role = ctx.unique_name("sim2real-xsvc-fedneg-")
    function = ctx.unique_name("sim2real-xsvc-fedneg-fn-")
    catalog = ctx.unique_name("sim2real_xsvc_fedneg_").replace("-", "_").lower()
    schema_b64 = base64.b64encode(
        pa.schema([pa.field("slot", pa.int32()), pa.field("zone", pa.string())])
        .serialize().to_pybytes()
    ).decode()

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

    # A just-created role is briefly not assumable by Lambda.
    for attempt in range(8):
        try:
            function_arn = lam.create_function(
                FunctionName=function, Runtime="python3.12", Role=role_arn,
                Handler="catalog_fn.handler", Code={"ZipFile": _zip()}, Timeout=30,
                Environment=_env(schema_b64, [_KNOWN]), Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda f=function: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    athena.create_data_catalog(
        Name=catalog, Type="LAMBDA", Parameters={"function": function_arn},
        Description=f"sim2real {CHECK}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda c=catalog: athena.delete_data_catalog(Name=c),
                             "InvalidRequestException"))

    served = athena.get_table_metadata(CatalogName=catalog, DatabaseName=_DB, TableName=_KNOWN)
    control = [(c["Name"], c["Type"]) for c in served["TableMetadata"]["Columns"]]
    assert control == [("slot", "int"), ("zone", "varchar")], (
        f"the served table read back with the columns {control!r}"
    )

    def ask():
        return athena.get_table_metadata(CatalogName=catalog, DatabaseName=_DB, TableName=_LATER)

    got = _refusal(ask)
    assert got == (
        "MetadataException",
        "Failed to invoke lambda function due to "
        f"com.amazonaws.services.lambda.invoke.LambdaFunctionException: no table {_DB}.{_LATER}",
    ), f"GetTableMetadata for an undescribed table answered {got!r}"
    assert _listed(athena, catalog) == [_KNOWN], (
        f"after the refusal the catalog lists {_listed(athena, catalog)!r}"
    )

    lam.update_function_configuration(
        FunctionName=function, Environment=_env(schema_b64, [_KNOWN, _LATER])
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    now = ask()["TableMetadata"]
    assert (now["Name"], [(c["Name"], c["Type"]) for c in now["Columns"]]) == (
        _LATER, [("slot", "int"), ("zone", "varchar")]
    ), f"once served, the table read back as {now!r}"
    assert sorted(_listed(athena, catalog)) == sorted([_LATER, _KNOWN]), (
        f"once both are served the catalog lists {_listed(athena, catalog)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
