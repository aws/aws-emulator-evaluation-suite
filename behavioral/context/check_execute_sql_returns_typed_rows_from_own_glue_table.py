"""execute-sql-returns-typed-rows-from-own-glue-table."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'execute-sql-returns-typed-rows-from-own-glue-table'
GROUP = 'sql'
SERVICES = ['context', 'glue', 'iam', 's3']

_ROWS = [(1, "harbor"), (2, "meadow"), (3, "summit"), (4, "canyon")]
_LONG_TYPES = frozenset({"TINYINT", "SMALLINT", "INTEGER", "BIGINT"})
_CONN_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_AC_ARN = r"^arn:aws[a-z-]*:context:{region}:{account}:agent-context/[a-z0-9]+(-[a-z0-9]+)*$"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _poll(ctx, read, done, what: str, want: float = 300.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _cap(ctx, want)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _discovery_mode(glue) -> str:
    return glue.get_catalog_discovery()["Mode"]


def _restore_discovery(ctx, glue, prior: str):
    """Put the account's catalog discovery back to the mode it had before the check."""

    def restore() -> None:
        if prior == "OPTED_IN":
            return
        glue.put_catalog_discovery(Mode="OPTED_OUT")
        _poll(ctx, lambda: _discovery_mode(glue), lambda m: m == "OPTED_OUT",
              "catalog discovery did not return to OPTED_OUT", 240.0)

    return restore


def _create_connection(ctx, client, **kwargs):
    """CreateConnection, retried while a just-created role or opt-in is not yet visible."""
    delay = 2.0
    for attempt in range(8):
        try:
            return client.create_connection(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _delete_agent_context(ctx, client, ac_id: str) -> None:
    client.delete_agent_context(agentContextId=ac_id)

    def gone() -> bool:
        try:
            client.get_agent_context(agentContextId=ac_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"agent context {ac_id} still readable after delete", 600.0)


def _delete_connection(ctx, client, conn_id: str) -> None:
    client.delete_connection(connectionId=conn_id)

    def gone() -> bool:
        try:
            client.get_connection(connectionId=conn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"connection {conn_id} still readable after delete", 300.0)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteSql over a connection to the caller's own Glue table answers one column entry per
    selected column and the filtered, ordered rows of the table's S3 data as typed values.

    Reference: https://docs.aws.amazon.com/context/latest/APIReference/API_ExecuteSql.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    client = ctx.client("context")
    account, region = ctx.account, ctx.region

    prior = _discovery_mode(glue)
    ctx.on_cleanup(_restore_discovery(ctx, glue, prior))
    if prior != "OPTED_IN":
        glue.put_catalog_discovery(Mode="OPTED_IN")
        _poll(ctx, lambda: _discovery_mode(glue), lambda m: m == "OPTED_IN",
              "catalog discovery did not reach OPTED_IN", 240.0)

    bucket = ctx.unique_name("sim2real-behav-ctxsql-").lower()
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    body = "".join(f"{n},{word}\n" for n, word in _ROWS)
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=body.encode())

    db = ctx.unique_name("sim2real_behav_ctxsql_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "seq", "Type": "int"}, {"Name": "place", "Type": "string"}],
            "Location": f"s3://{bucket}/rows/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    table_arn = f"arn:aws:glue:{region}:{account}:table/{db}/{table}"
    catalog_arn = f"arn:aws:glue:{region}:{account}:catalog"

    ingest_role = ctx.unique_name("sim2real-behav-ctxsql-ing-")
    iam.create_role(RoleName=ingest_role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": account}}}],
    }), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ingest_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=ingest_role, PolicyName="send-metadata", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
             "Condition": {"StringEquals": {"aws:ResourceAccount": "${aws:PrincipalAccount}"}}},
            {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=ingest_role, PolicyName="send-metadata"),
        "NoSuchEntity"))

    read_role = ctx.unique_name("sim2real-behav-ctxsql-read-")
    read_role_arn = iam.create_role(RoleName=read_role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "context.amazonaws.com"},
                       "Action": ["sts:AssumeRole", "sts:SetContext"],
                       "Condition": {"StringEquals": {"aws:SourceAccount": account}}}],
    }), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=read_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=read_role, PolicyName="read-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetPartitions"],
             "Resource": [catalog_arn, f"arn:aws:glue:{region}:{account}:database/{db}",
                          f"arn:aws:glue:{region}:{account}:table/{db}/*"]},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=read_role, PolicyName="read-table"),
        "NoSuchEntity"))

    conn = _create_connection(
        ctx, client,
        name=ctx.unique_name("sim2real-behav-ctxsql-conn-"),
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}},
        scope={"selectors": [{"path": [{"level": "glueCatalog", "id": catalog_arn},
                                       {"level": "glueDatabase", "id": db}]}]},
        accessConfig={"iamRole": {"roleArn": read_role_arn}},
        ingestionConfig={"roleArn": f"arn:aws:iam::{account}:role/{ingest_role}"},
        tags={"sim2real": CHECK},
    )
    conn_id = conn["id"]
    assert _CONN_ID.match(conn_id), f"CreateConnection id {conn_id!r} is off the documented pattern"
    ctx.on_cleanup(_teardown(lambda: _delete_connection(ctx, client, conn_id),
                             "ResourceNotFoundException"))

    ac = client.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctxsql-ac-"),
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{region}::ontology/data"}],
        }],
        tags={"sim2real": CHECK},
    )
    ac_id = ac["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_agent_context(ctx, client, ac_id),
                             "ResourceNotFoundException"))
    assert re.match(_AC_ARN.format(region=region, account=account), ac["arn"]), (
        f"CreateAgentContext arn {ac['arn']!r} is not an agent-context ARN in this account and Region"
    )
    status = _poll(ctx, lambda: client.get_agent_context(agentContextId=ac_id)["status"],
                   lambda s: s in ("ACTIVE", "FAILED"), "agent context never settled", 600.0)
    assert status == "ACTIVE", f"agent context settled as {status!r}, expected 'ACTIVE'"

    statement = (
        f'SELECT "place", "seq" FROM "{table_arn}" WHERE "seq" >= 2 ORDER BY "seq" DESC'
    )
    try:
        out = client.execute_sql(
            agentContextId=ac_id, connectionId=conn_id,
            query={"sql": {"statement": statement, "tables": [{"glueTableArn": table_arn}]}},
        )
    except ClientError as exc:
        raise AssertionError(f"ExecuteSql was refused: {exc.response['Error']!r}") from exc

    # A column's SqlType fixes its SqlValue member: longValue carries only TINYINT, SMALLINT,
    # INTEGER or BIGINT, and free text in stringValue only VARCHAR (other text types are fixed formats).
    names = [c["name"] for c in out["columnMetadata"]]
    assert names == ["place", "seq"], f"columnMetadata names were {names!r}, expected place then seq"
    place_type, seq_type = (c["type"] for c in out["columnMetadata"])
    assert place_type == "VARCHAR", f"place column typed {place_type!r}, expected VARCHAR"
    assert seq_type in _LONG_TYPES, (
        f"seq column typed {seq_type!r}, expected one of {sorted(_LONG_TYPES)}"
    )
    rows = [[v for v in r["values"]] for r in out["rows"]]
    want = [[{"stringValue": w}, {"longValue": n}] for n, w in sorted(_ROWS, reverse=True) if n >= 2]
    assert rows == want, f"ExecuteSql rows were {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
