"""athena-set-tblproperties-merges-into-the-glue-table-and-keeps-its-columns."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-set-tblproperties-merges-into-the-glue-table-and-keeps-its-columns"
GROUP = "catalog-properties"
SERVICES = ["athena", "glue"]

_DATA = "31|amber\n44|cobalt\n"
_KEY = "read_restored_glacier_objects"


def _sql_ident(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_workgroup(athena, workgroup: str) -> None:
    """Delete ``workgroup``; only Athena's not-found answer to a read counts as already gone."""
    try:
        athena.get_work_group(WorkGroup=workgroup)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and "not found" in err["Message"].lower():
            return
        raise
    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)


def _run_sql(ctx, athena, workgroup: str, db: str, sql: str) -> dict:
    """Start ``sql`` and poll it to SUCCEEDED, FAILED or CANCELLED."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": db},
    )["QueryExecutionId"]
    remaining = ctx.time_left()
    budget = min(180.0, remaining - 20) if remaining else 180.0
    end = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if status["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"{sql!r} was still {status['Status']['State']!r} after {budget}s")
        time.sleep(1)


def _values(athena, status: dict) -> list[list[str]]:
    state = status["Status"]["State"]
    assert state == "SUCCEEDED", (
        f"{status['Query']!r} ended {state!r}: {status['Status'].get('AthenaError')!r}"
    )
    rows = []
    for page in athena.get_paginator("get_query_results").paginate(
            QueryExecutionId=status["QueryExecutionId"]):
        rows.extend([c.get("VarCharValue") for c in r["Data"]] for r in page["ResultSet"]["Rows"])
    return rows


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ALTER TABLE SET TBLPROPERTIES in Athena adds the property to the Glue table's existing
    Parameters and keeps its columns, storage descriptor and rows."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-tblp-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="tbl/rows.txt", Body=_DATA.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-tblp-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _drop_workgroup(athena, w))

    db = _sql_ident(ctx, "sim2real_xsvc_tblp_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_database(Name=d), "EntityNotFoundException"))
    columns = [{"Name": "code", "Type": "int"}, {"Name": "shade", "Type": "string"}]
    serde = {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
             "Parameters": {"field.delim": "|"}}
    glue.create_table(DatabaseName=db, TableInput={
        "Name": "swatches",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "owner_team": "palette"},
        "StorageDescriptor": {
            "Columns": columns,
            "Location": f"s3://{bucket}/tbl/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": serde,
        },
    })
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_table(DatabaseName=d, Name="swatches"),
                             "EntityNotFoundException"))

    _values(athena, _run_sql(ctx, athena, workgroup, db,
                             f"ALTER TABLE swatches SET TBLPROPERTIES ('{_KEY}' = 'true')"))

    table = glue.get_table(DatabaseName=db, Name="swatches")["Table"]
    params = table.get("Parameters", {})
    kept = {k: params.get(k) for k in ("classification", "owner_team", _KEY)}
    assert kept == {"classification": "csv", "owner_team": "palette", _KEY: "true"}, (
        f"Glue Parameters after SET TBLPROPERTIES were {params!r}; expected the two original "
        f"properties beside {_KEY}=true"
    )
    sd = table["StorageDescriptor"]
    assert sd["Columns"] == columns, f"Glue columns became {sd['Columns']!r}, expected {columns!r}"
    assert sd["Location"] == f"s3://{bucket}/tbl/", f"Glue location became {sd['Location']!r}"
    assert sd["SerdeInfo"].get("Parameters") == {"field.delim": "|"}, (
        f"Glue serde parameters became {sd['SerdeInfo'].get('Parameters')!r}"
    )

    versions = []
    for page in glue.get_paginator("get_table_versions").paginate(DatabaseName=db,
                                                                  TableName="swatches"):
        versions.extend(page["TableVersions"])
    assert len(versions) == 2, (
        f"Glue lists {len(versions)} versions of the table, expected the original and the altered"
    )

    rows = _values(athena, _run_sql(ctx, athena, workgroup, db,
                                    "SELECT code, shade FROM swatches ORDER BY code"))
    assert rows[1:] == [["31", "amber"], ["44", "cobalt"]], (
        f"Athena read {rows!r} from the altered table, expected the two pipe-delimited rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
