"""query-naming-a-deleted-glue-data-catalog-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-naming-a-deleted-glue-data-catalog-rejected"
GROUP = "data-catalogs"
SERVICES = ["athena", "glue"]

_STOPPED = ("SUCCEEDED", "FAILED", "CANCELLED")
_CSV = "7,north\n8,south\n"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _wipe_workgroup(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException" and "is not found" in err["Message"]):
            raise


def _wipe_catalog(athena, name: str) -> None:
    try:
        athena.delete_data_catalog(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != ("InvalidRequestException",
                                             f"DataCatalog {name} was not found"):
            raise


def _query(ctx, athena, workgroup: str, catalog: str, database: str, sql: str) -> dict:
    """Start ``sql`` with ``catalog`` as its context and poll it to a terminal state."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": catalog, "Database": database},
    )["QueryExecutionId"]
    left = ctx.time_left()
    stop = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 40.0)))
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _STOPPED:
            return qe
        if time.monotonic() > stop:
            raise AssertionError(f"{sql!r} was still {qe['Status']['State']!r} at its limit")
        time.sleep(1)


def _rows(athena, execution: dict) -> list[tuple]:
    status = execution["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"the query ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    out: list[tuple] = []
    pages = athena.get_paginator("get_query_results").paginate(
        QueryExecutionId=execution["QueryExecutionId"])
    for page in pages:
        out.extend(tuple(c.get("VarCharValue") for c in r["Data"]) for r in page["ResultSet"]["Rows"])
    return sorted(out[1:])


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Athena to refuse the call, it answered {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A query run in a registered GLUE data catalog reads the Glue table's rows; once the catalog
    is deleted the same query is refused, while the default catalog still serves the same rows."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-dcq-").lower()
    spec = {"Bucket": bucket}
    # A bucket in us-east-1 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda b=bucket: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="zones/rows.csv", Body=_CSV.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-dcq-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/output/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _wipe_workgroup(athena, w))

    database = ctx.unique_name("sim2real_xsvc_dcq_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "zones",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "code", "Type": "int"}, {"Name": "zone", "Type": "string"}],
            "Location": f"s3://{bucket}/zones/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name="zones"),
                             "EntityNotFoundException"))

    catalog = ctx.unique_name("sim2real-xsvc-dcq-")
    athena.create_data_catalog(Name=catalog, Type="GLUE", Parameters={"catalog-id": ctx.account},
                               Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=catalog: _wipe_catalog(athena, n))

    expected = sorted(tuple(line.split(",")) for line in _CSV.splitlines())
    sql = "SELECT code, zone FROM zones"
    served = _rows(athena, _query(ctx, athena, workgroup, catalog, database, sql))
    assert served == expected, f"the registered catalog served {served!r}, expected {expected!r}"

    athena.delete_data_catalog(Name=catalog)
    gone = _refused(lambda: athena.get_data_catalog(Name=catalog))
    assert gone == ("InvalidRequestException", f"DataCatalog {catalog} was not found."), (
        f"GetDataCatalog after the delete answered {gone!r}"
    )

    after = _query(ctx, athena, workgroup, catalog, database, sql)
    status = after["Status"]
    error = status.get("AthenaError", {})
    got = (status["State"], error.get("ErrorCategory"), error.get("ErrorType"),
           status.get("StateChangeReason"))
    column = sql.index("zones") + 1
    reason = f"CATALOG_NOT_FOUND: line 1:{column}: Catalog '{catalog}' does not exist"
    assert got == ("FAILED", 2, 1006, reason), (
        f"the query naming the deleted catalog reported {got!r}"
    )

    default = _rows(athena, _query(ctx, athena, workgroup, "AwsDataCatalog", database, sql))
    assert default == expected, f"the default catalog served {default!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
