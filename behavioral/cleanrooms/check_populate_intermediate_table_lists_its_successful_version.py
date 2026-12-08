"""populate-intermediate-table-lists-its-successful-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "populate-intermediate-table-lists-its-successful-version"
GROUP = "data-plane"
SERVICES = ["cleanrooms"]

_UUID_LEN = 36
# A version is named by the UTC instant its populate started, at sub-second precision.
_VERSION_ID = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
_ROWS = "member_key,tier\nm-100,gold\nm-200,silver\nm-300,gold\n"


def _not_found(undo, *codes: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _is_uuid(value) -> bool:
    parts = value.split("-") if isinstance(value, str) else []
    return len(value or "") == _UUID_LEN and [len(p) for p in parts] == [8, 4, 4, 4, 12]


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _retry_on_propagation(call, code: str, attempts: int = 8):
    """Run ``call`` and retry, with backoff, while a role the check just created is not yet usable."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _wait_for_status(ctx, cr, membership_id: str, table_id: str, done: set[str]) -> dict:
    """Read the intermediate table until its status is one of ``done``, bounded by the check budget."""
    left = ctx.time_left()
    _budget_s = max(60.0, (left if left is not None else 1500.0) - 120.0)
    deadline = time.monotonic() + _budget_s
    while True:
        table = cr.get_intermediate_table(
            membershipIdentifier=membership_id, intermediateTableIdentifier=table_id
        )["intermediateTable"]
        if table["status"] in done:
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"intermediate table still {table['status']!r} after {_budget_s:.0f}s of polling"
            )
        time.sleep(2)


def _listed_versions(cr, membership_id: str, table_id: str) -> list[dict]:
    out, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        page = cr.list_intermediate_table_versions(
            membershipIdentifier=membership_id, intermediateTableIdentifier=table_id, **kw
        )
        out.extend(page["intermediateTableVersionSummaries"])
        token = page.get("nextToken")
        if not token:
            return out


def _listed_table_ids(cr, membership_id: str) -> set[str]:
    ids, token = set(), None
    while True:
        kw = {"nextToken": token} if token else {}
        page = cr.list_intermediate_tables(membershipIdentifier=membership_id, **kw)
        ids.update(s["id"] for s in page["intermediateTableSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Populating an intermediate table from the caller's own table runs one query that ends
    POPULATE_SUCCESS: the version it returned is the only listed version and the active one,
    and the table's schema holds exactly the columns the stored query selects.
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    account = ctx.client("sts").get_caller_identity()["Account"]
    suffix = ctx.unique_name("x").split("x", 1)[1].lower().replace("-", "")[:10]

    bucket = f"sim2real-cr-pop-{suffix}"
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_not_found(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="members/part-0.csv", Body=_ROWS.encode())

    database = f"sim2real_cr_pop_{suffix}"
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_not_found(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": "members",
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [{"Name": "member_key", "Type": "string"}, {"Name": "tier", "Type": "string"}],
                "Location": f"s3://{bucket}/members/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )

    role_name = f"sim2real-cr-pop-{suffix}"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_not_found(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartitions",
                    "glue:GetPartition", "glue:BatchGetPartition", "glue:GetSchemaVersion"],
         "Resource": [f"arn:aws:glue:{ctx.region}:{account}:catalog",
                      f"arn:aws:glue:{ctx.region}:{account}:database/{database}",
                      f"arn:aws:glue:{ctx.region}:{account}:table/{database}/*"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="read-members", PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(_not_found(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-members"), "NoSuchEntity"))

    collab_id = cr.create_collaboration(
        name=f"sim2real-cr-pop-{suffix}", description="single-member collaboration",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_not_found(
        lambda: cr.delete_collaboration(collaborationIdentifier=collab_id), "ResourceNotFoundException"))
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]

    configured_id = cr.create_configured_table(
        name=f"sim2real-cr-pop-{suffix}",
        tableReference={"glue": {"databaseName": database, "tableName": "members"}},
        allowedColumns=["member_key", "tier"], analysisMethod="DIRECT_QUERY",
        tags={"sim2real": CHECK},
    )["configuredTable"]["id"]
    ctx.on_cleanup(_not_found(
        lambda: cr.delete_configured_table(configuredTableIdentifier=configured_id),
        "ResourceNotFoundException"))
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=configured_id, analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedAnalyses": ["ANY_QUERY"],
                                              "allowedAnalysisProviders": [account]}}},
    )

    assoc_name = f"members_{suffix}"
    assoc_id = _retry_on_propagation(lambda: cr.create_configured_table_association(
        name=assoc_name, membershipIdentifier=membership_id,
        configuredTableIdentifier=configured_id, roleArn=role_arn, tags={"sim2real": CHECK},
    )["configuredTableAssociation"]["id"], "AccessDeniedException")
    ctx.on_cleanup(_not_found(lambda: cr.delete_configured_table_association(
        membershipIdentifier=membership_id, configuredTableAssociationIdentifier=assoc_id),
        "ResourceNotFoundException"))

    created = cr.create_intermediate_table(
        membershipIdentifier=membership_id, name=f"gold_members_{suffix}",
        populationAnalysisConfiguration={"sqlParameters": {
            "queryString": f"SELECT member_key, tier FROM {assoc_name} WHERE tier = 'gold'"}},
        retentionInDays=1, tags={"sim2real": CHECK},
    )["intermediateTable"]
    table_id = created["id"]
    ctx.on_cleanup(_not_found(lambda: cr.delete_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=table_id),
        "ResourceNotFoundException"))
    assert _is_uuid(table_id), f"intermediate table id is not a UUID: {table_id!r}"
    assert created["status"] == "CREATED", f"a new intermediate table was {created['status']!r}"

    populated = _retry_on_propagation(lambda: cr.populate_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=table_id,
        computeConfiguration={"queryComputeConfiguration": {"type": "CR.1X", "number": 2}},
    ), "AccessDeniedException")
    version_id, analysis_id = populated["versionId"], populated["analysisId"]
    assert _VERSION_ID.match(version_id or ""), (
        f"populate returned a versionId that is not a UTC timestamp: {version_id!r}")
    assert _is_uuid(analysis_id), f"populate returned an analysisId that is not a UUID: {analysis_id!r}"
    assert populated["analysisType"] == "QUERY", (
        f"a SQL-defined table populated through {populated['analysisType']!r}, expected 'QUERY'")

    final = _wait_for_status(ctx, cr, membership_id, table_id, {"POPULATE_SUCCESS", "POPULATE_FAILED"})
    assert final["status"] == "POPULATE_SUCCESS", (
        f"populate ended {final['status']!r}: {final.get('statusReason')!r}")
    active = final.get("intermediateTableVersion") or {}
    assert active.get("versionId") == version_id, (
        f"active version {active.get('versionId')!r} is not the populated version")
    assert active.get("analysisId") == analysis_id, (
        f"active version's analysis {active.get('analysisId')!r} is not the populate analysis")
    columns = [c["name"] for c in (final.get("schema") or {}).get("columns", [])]
    assert columns == ["member_key", "tier"], f"populated schema columns were {columns!r}"
    deps = [(d["name"], d["type"], d["parentType"], d["creatorAccountId"] == account)
            for d in final.get("tableDependencies", [])]
    assert deps == [(assoc_name, "TABLE", "DIRECT", True)], (
        f"table dependencies were {[d[:3] for d in deps]!r}, owned by the caller: {[d[3] for d in deps]!r}")

    query = cr.get_protected_query(
        membershipIdentifier=membership_id, protectedQueryIdentifier=analysis_id)["protectedQuery"]
    assert query["status"] == "SUCCESS", f"the populate query reads {query['status']!r}"

    versions = _listed_versions(cr, membership_id, table_id)
    assert [v["versionId"] for v in versions] == [version_id], (
        f"listed versions {[v['versionId'] for v in versions]!r}, expected only the populated one")
    only = versions[0]
    assert only["tableId"] == table_id, f"the version names table {only['tableId']!r}"
    assert only["analysisId"] == analysis_id, f"the version names analysis {only['analysisId']!r}"
    assert only["status"] == "POPULATE_SUCCESS", f"the listed version is {only['status']!r}"

    assert table_id in _listed_table_ids(cr, membership_id), "the populated table is not listed"
    cr.delete_intermediate_table(membershipIdentifier=membership_id, intermediateTableIdentifier=table_id)
    assert table_id not in _listed_table_ids(cr, membership_id), "a deleted table is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
