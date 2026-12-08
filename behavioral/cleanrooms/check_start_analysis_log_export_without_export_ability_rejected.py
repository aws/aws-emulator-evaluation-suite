"""start-analysis-log-export-without-export-ability-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-analysis-log-export-without-export-ability-rejected"
GROUP = "analysis-log-export"
SERVICES = ["cleanrooms"]

_TAG = {"sim2real": CHECK}
_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TERMINAL = {"SUCCESS", "FAILED", "CANCELLED", "TIMED_OUT"}
_BASE_ABILITIES = ["CAN_QUERY", "CAN_RECEIVE_RESULTS"]
_EXPORT_ABILITY = "CAN_EXPORT_QUERY_ANALYSIS_LOG"
_ANY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone_ok(undo, *not_found: str):
    """Wrap a delete so that only the resource's own not-found codes are treated as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_for(read, finished, budget_s: float, label: str):
    """Poll ``read()`` until ``finished(value)``; raise naming ``label`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 5.0)


def _allow(ctx, cap_s: float) -> float:
    """A wait bound under what the check has left, keeping a teardown reserve, never under 30 s."""
    return max(30.0, min(cap_s, ctx.time_left() - 150.0))


def _while_propagating(fn, attempts: int = 8):
    """Retry ``fn`` while a new role is not yet assumable by the service (bounded, backing off)."""
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            if n == attempts - 1:
                raise
            time.sleep(min(3.0 * 2 ** n, 20.0))
    raise AssertionError("unreachable")


def _keys(s3, bucket: str, prefix: str) -> dict[str, int]:
    sizes: dict[str, int] = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        sizes.update({o["Key"]: o["Size"] for o in page.get("Contents", [])})
    return sizes


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _new_bucket(ctx, s3, stem: str) -> str:
    name = ctx.unique_name(f"sim2real-crgate-{stem}-").lower().replace("_", "-")[:63]
    # CreateBucket takes no LocationConstraint in us-east-1, S3's default Region.
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **config)
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam, account: str, data_bucket: str, results_bucket: str) -> str:
    """A role Clean Rooms assumes to read the catalog table's objects and write results and logs."""
    role = ctx.unique_name("sim2real-crgate-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartition",
                    "glue:GetPartitions", "glue:BatchGetPartition", "glue:GetSchemaVersion"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{data_bucket}", f"arn:aws:s3:::{data_bucket}/*"]},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{results_bucket}", f"arn:aws:s3:::{results_bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="query-and-log-access", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-and-log-access"), "NoSuchEntity"))
    return arn


def _remove_collaboration(cr, collab_id: str, membership: dict) -> None:
    """The creator's membership can be deleted only after its collaboration is gone."""
    cr.delete_collaboration(collaborationIdentifier=collab_id)
    if "id" in membership:
        _gone_ok(lambda: cr.delete_membership(membershipIdentifier=membership["id"]),
                 "ResourceNotFoundException")()


def _finish_query(cr, membership_id: str, query_id: str) -> None:
    """Cancel a query still running and wait until it is terminal before what it uses is deleted."""

    def read():
        return cr.get_protected_query(
            membershipIdentifier=membership_id, protectedQueryIdentifier=query_id)["protectedQuery"]

    if read()["status"] not in _TERMINAL:
        _gone_ok(lambda: cr.update_protected_query(
            membershipIdentifier=membership_id, protectedQueryIdentifier=query_id,
            targetStatus="CANCELLED"), "ResourceNotFoundException")()
    _wait_for(read, lambda q: q["status"] in _TERMINAL, 300.0, "protected query terminal")


def _export_read(cr, membership_id: str, export_id: str):
    return lambda: cr.get_analysis_log_export(
        membershipIdentifier=membership_id, analysisLogExportIdentifier=export_id)["analysisLogExport"]


def _export_landed(export: dict) -> bool:
    """True at SUCCESS; a FAILED export ends the wait at once, quoting its error."""
    if export["status"] == "FAILED":
        raise AssertionError(f"analysis log export FAILED: {export.get('error')!r}")
    return export["status"] == "SUCCESS"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After its own Spark query succeeds, a membership without CAN_EXPORT_QUERY_ANALYSIS_LOG is refused
    StartAnalysisLogExport and has no export listed or delivered, while a twin membership holding the
    ability exports its query's log to the same bucket."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    account = ctx.client("sts").get_caller_identity()["Account"]

    data = _new_bucket(ctx, s3, "data")
    results = _new_bucket(ctx, s3, "res")
    s3.put_object(Bucket=data, Key="parts/p0.csv", Body=b"part,count\nA1,3\nB2,5\n")

    database = ctx.unique_name("sim2real_crgate_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags=_TAG)
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "parts", "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "part", "Type": "string"}, {"Name": "count", "Type": "string"}],
            "Location": f"s3://{data}/parts/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_table(DatabaseName=database, Name="parts"),
                            "EntityNotFoundException"))
    role_arn = _service_role(ctx, iam, account, data, results)

    twins: dict[str, dict[str, str]] = {}
    for label, abilities in (("without", _BASE_ABILITIES), ("with", _BASE_ABILITIES + [_EXPORT_ABILITY])):
        collab_id = cr.create_collaboration(
            name=ctx.unique_name(f"sim2real-crgate-{label}-"), description=f"log export gate {label}",
            members=[], creatorMemberAbilities=abilities, creatorDisplayName=f"solo-{label}",
            queryLogStatus="DISABLED", analyticsEngine="SPARK", tags=_TAG,
        )["collaboration"]["id"]
        membership: dict[str, str] = {}
        ctx.on_cleanup(lambda c=collab_id, m=membership: _remove_collaboration(cr, c, m))
        assert _ID.match(collab_id), f"{label}: collaboration id {collab_id!r} is not a UUID"
        created = _while_propagating(lambda c=collab_id, p=label: cr.create_membership(
            collaborationIdentifier=c, queryLogStatus="DISABLED", tags=_TAG,
            defaultResultConfiguration={"roleArn": role_arn, "outputConfiguration": {
                "s3": {"bucket": results, "keyPrefix": f"{p}/results/", "resultFormat": "CSV"}}},
        ))["membership"]
        membership["id"] = created["id"]
        assert _ID.match(created["id"]), f"{label}: membership id {created['id']!r} is not a UUID"
        assert sorted(created["memberAbilities"]) == sorted(abilities), (
            f"{label}: membership abilities {created['memberAbilities']!r}, expected {abilities!r}")
        twins[label] = {"collab": collab_id, "membership": created["id"]}

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crgate-parts-"),
        tableReference={"glue": {"databaseName": database, "tableName": "parts"}},
        allowedColumns=["part", "count"], analysisMethod="DIRECT_QUERY", tags=_TAG,
    )["configuredTable"]["id"]
    ctx.on_cleanup(_gone_ok(lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
                            "ResourceNotFoundException"))
    assert _ID.match(table_id), f"configured table id {table_id!r} is not a UUID"
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedAnalyses": ["ANY_QUERY"],
                                              "allowedAnalysisProviders": [account]}}},
    )
    for twin in twins.values():
        mid = twin["membership"]
        assoc_id = _while_propagating(lambda m=mid: cr.create_configured_table_association(
            name="parts_view", membershipIdentifier=m, configuredTableIdentifier=table_id,
            roleArn=role_arn, tags=_TAG,
        ))["configuredTableAssociation"]["id"]
        ctx.on_cleanup(_gone_ok(lambda a=assoc_id, m=mid: cr.delete_configured_table_association(
            configuredTableAssociationIdentifier=a, membershipIdentifier=m), "ResourceNotFoundException"))
        assert _ID.match(assoc_id), f"configured table association id {assoc_id!r} is not a UUID"

    for twin in twins.values():
        mid = twin["membership"]
        qid = _while_propagating(lambda m=mid: cr.start_protected_query(
            type="SQL", membershipIdentifier=m,
            sqlParameters={"queryString": "SELECT part, count FROM parts_view"},
            computeConfiguration={"worker": {"type": "CR.1X", "number": 2}},
        ))["protectedQuery"]["id"]
        ctx.on_cleanup(lambda m=mid, q=qid: _finish_query(cr, m, q))
        assert _ID.match(qid), f"protected query id {qid!r} is not a UUID"
        twin["query"] = qid
    for label, twin in twins.items():
        ended = _wait_for(
            lambda t=twin: cr.get_protected_query(membershipIdentifier=t["membership"],
                                                  protectedQueryIdentifier=t["query"])["protectedQuery"],
            lambda q: q["status"] in _TERMINAL, _allow(ctx, 900.0), f"{label} query terminal")
        assert ended["status"] == "SUCCESS", f"{label}: query ended {ended['status']!r}: {ended.get('error')!r}"

    def export(label: str):
        twin = twins[label]
        return lambda: cr.start_analysis_log_export(
            membershipIdentifier=twin["membership"], analysisId=twin["query"], analysisType="PROTECTED_QUERY",
            resultConfiguration={"outputConfiguration": {"s3": {"bucket": results, "keyPrefix": f"{label}/logs/"}}},
        )

    lacking = twins["without"]
    code, message = _refusal(export("without"))
    # Graded by template: the run-minted membership and collaboration ids are masked.
    assert (code, _ANY_ID.sub("<id>", message)) == (
        "AccessDeniedException",
        "Membership '<id>' in collaboration '<id>' does not have permission to request query analysis "
        "logs. Please add the CAN_EXPORT_QUERY_ANALYSIS_LOG member ability and try again.",
    ), f"membership without the ability got {(code, message)!r}"
    assert lacking["membership"] in message, "the refusal does not name the refused membership's id"

    holding = twins["with"]
    started = export("with")()["analysisLogExport"]
    export_id = started["analysisLogExportId"]
    ctx.on_cleanup(lambda: _wait_for(_export_read(cr, holding["membership"], export_id),
                                     lambda e: e["status"] != "IN_PROGRESS", 300.0, "export terminal"))
    assert _ID.match(export_id), f"analysisLogExportId {export_id!r} is not a UUID"
    assert started["analysisId"] == holding["query"], f"export started for {started['analysisId']!r}"
    _wait_for(_export_read(cr, holding["membership"], export_id), _export_landed,
              _allow(ctx, 600.0), "control export SUCCESS")
    listed = cr.list_analysis_log_exports(membershipIdentifier=holding["membership"])["analysisLogExports"]
    assert [(e["analysisLogExportId"], e["status"]) for e in listed] == [(export_id, "SUCCESS")], (
        f"the membership holding the ability lists {listed!r}")
    delivered = _keys(s3, results, "with/logs/")
    assert delivered.get("with/logs/validationSuccess") == 0 and any(
        f"analysis={holding['query']}/{export_id}/" in k for k in delivered), (
        f"control export wrote {sorted(delivered)!r}")

    none_listed = cr.list_analysis_log_exports(membershipIdentifier=lacking["membership"])["analysisLogExports"]
    assert none_listed == [], f"the refused membership lists exports {none_listed!r}"
    stray = _keys(s3, results, "without/logs/")
    assert stray == {}, f"the refused export wrote {sorted(stray)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
