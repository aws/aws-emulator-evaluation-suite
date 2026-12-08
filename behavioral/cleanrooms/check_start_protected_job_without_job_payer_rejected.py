"""start-protected-job-without-job-payer-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-protected-job-without-job-payer-rejected"
GROUP = "validation"
SERVICES = ["cleanrooms"]

_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ALIAS = "orders"
_TABLE = "order_lines"
_JOB_CODE = """
def entrypoint(context):
    return {"results": {"all": context["referencedTables"]["orders"]}}
"""
_NO_PAYER_MESSAGE = (
    "There are no payer candidates for job compute. "
    "You must configure a payer candidate for this collaboration before running a job."
)
_NO_JOB_PAYER = {"queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": False}}
_JOB_PAYER = {"queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": True}}
_TAG = {"sim2real": CHECK}


def _ignoring(codes: tuple[str, ...], fn):
    """A teardown step that treats the listed not-found codes as already done."""
    def step() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return step


def _after_iam_settles(ctx, fn):
    """``fn()``, repeated while a just-created role is not yet usable by the service."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 120.0) - 60))
    pause = 2.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            settling = exc.response["Error"]["Code"] == "AccessDeniedException" or (
                exc.response.get("reason") == "IAM_SYNCHRONIZATION_DELAY"
            )
            if not settling or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if entries:
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": e["Key"], "VersionId": e["VersionId"]} for e in entries],
                "Quiet": True,
            })
    s3.delete_bucket(Bucket=bucket)


def _cancel_and_settle(ctx, cr, membership_id: str, job_id: str) -> None:
    """Cancels a job still running and waits until it has ended."""
    ref = {"membershipIdentifier": membership_id, "protectedJobIdentifier": job_id}
    if cr.get_protected_job(**ref)["protectedJob"]["status"] in ("SUBMITTED", "STARTED"):
        cr.update_protected_job(targetStatus="CANCELLED", **ref)
    deadline = time.monotonic() + max(60.0, min(900.0, (ctx.time_left() or 900.0) - 60))
    while True:
        if cr.get_protected_job(**ref)["protectedJob"]["status"] in ("CANCELLED", "SUCCESS", "FAILED"):
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"protected job {job_id} has not ended; its resources stay in place")
        time.sleep(2)


def _job_ids(cr, membership_id: str) -> list[str]:
    ids: list[str] = []
    for page in cr.get_paginator("list_protected_jobs").paginate(membershipIdentifier=membership_id):
        ids += [job["id"] for job in page["protectedJobs"]]
    return ids


def _spark_member(ctx, cr, payment: dict, bucket: str, role_arn: str, table_id: str, account: str):
    """A one-member Spark collaboration whose creator and membership take ``payment``, with the
    configured table associated and a PySpark template over it; returns the membership id and
    the template ARN."""
    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crnp-collab-"),
        description="single member spark collaboration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RUN_JOB", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        analyticsEngine="SPARK",
        creatorPaymentConfiguration=payment,
        tags=_TAG,
    )["collaboration"]["id"]
    # Deleting the collaboration also ends the creator's membership, which cannot be
    # deleted on its own while ACTIVE.
    ctx.on_cleanup(_ignoring(("ResourceNotFoundException",),
                             lambda: cr.delete_collaboration(collaborationIdentifier=collab_id)))
    assert _ID.match(collab_id), f"collaboration id is not a UUID ({len(collab_id)} chars)"

    membership = _after_iam_settles(ctx, lambda: cr.create_membership(
        collaborationIdentifier=collab_id,
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        defaultJobResultConfiguration={
            "outputConfiguration": {"s3": {"bucket": bucket, "keyPrefix": "results"}},
            "roleArn": role_arn,
        },
        paymentConfiguration=payment,
        tags=_TAG,
    )["membership"])
    membership_id = membership["id"]
    assert _ID.match(membership_id), f"membership id is not a UUID ({len(membership_id)} chars)"
    stored = cr.get_membership(membershipIdentifier=membership_id)["membership"]
    assert stored["status"] == "ACTIVE", f"membership status {stored['status']!r}"
    assert stored["paymentConfiguration"]["jobCompute"] == payment["jobCompute"], (
        f"stored job compute payment {stored['paymentConfiguration'].get('jobCompute')!r}, "
        f"sent {payment['jobCompute']!r}"
    )

    assoc_id = _after_iam_settles(ctx, lambda: cr.create_configured_table_association(
        name=_ALIAS, membershipIdentifier=membership_id,
        configuredTableIdentifier=table_id, roleArn=role_arn, tags=_TAG,
    )["configuredTableAssociation"]["id"])
    ctx.on_cleanup(_ignoring(("ResourceNotFoundException",),
                             lambda: cr.delete_configured_table_association(
                                 membershipIdentifier=membership_id,
                                 configuredTableAssociationIdentifier=assoc_id)))
    assert _ID.match(assoc_id), f"association id is not a UUID ({len(assoc_id)} chars)"
    cr.create_configured_table_association_analysis_rule(
        membershipIdentifier=membership_id,
        configuredTableAssociationIdentifier=assoc_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedResultReceivers": [account]}}},
    )

    template = _after_iam_settles(ctx, lambda: cr.create_analysis_template(
        membershipIdentifier=membership_id,
        name="read_all_rows",
        format="PYSPARK_2_0",
        source={"artifacts": {"entryPoint": {"location": {"bucket": bucket, "key": "script/entry.py"}},
                              "roleArn": role_arn}},
        schema={"referencedTables": [_ALIAS]},
        tags=_TAG,
    )["analysisTemplate"])
    template_id = template["id"]
    ctx.on_cleanup(_ignoring(("ResourceNotFoundException",),
                             lambda: cr.delete_analysis_template(
                                 membershipIdentifier=membership_id,
                                 analysisTemplateIdentifier=template_id)))
    assert _ID.match(template_id), f"analysis template id is not a UUID ({len(template_id)} chars)"
    assert template["arn"] == f"{membership['arn']}/analysistemplate/{template_id}", (
        "analysis template ARN is not the membership ARN plus /analysistemplate/<id>"
    )
    assert _job_ids(cr, membership_id) == [], "a new membership already lists protected jobs"
    return membership_id, template["arn"]


def _start(cr, membership_id: str, template_arn: str, account: str) -> dict:
    return cr.start_protected_job(
        type="PYSPARK",
        membershipIdentifier=membership_id,
        jobParameters={"analysisTemplateArn": template_arn},
        resultConfiguration={"outputConfiguration": {"member": {"accountId": account}}},
        computeConfiguration={"worker": {"type": "CR.1X", "number": 4}},
    )["protectedJob"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartProtectedJob is refused with ValidationException, and no job is listed, where the
    collaboration creator and membership both decline job compute costs; the identical call in a
    twin whose creator and membership accept them starts a listed job."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-crnp-data-").lower().replace("_", "-")[:63]
    if ctx.region == "us-east-1":
        # The one Region whose CreateBucket rejects a LocationConstraint.
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignoring(("NoSuchBucket",), lambda: _empty_bucket_then_delete(s3, bucket)))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="table/part-0.csv", Body=b"sku,qty\nA1,3\nB2,5\n")
    # An analysis template's code object must carry a SHA-256 checksum.
    put = s3.put_object(Bucket=bucket, Key="script/entry.py", Body=_JOB_CODE.encode(),
                        ChecksumAlgorithm="SHA256")
    assert put.get("VersionId"), "a versioned bucket returned no VersionId for the job script"

    database = ctx.unique_name("sim2real_crnp_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags=_TAG)
    ctx.on_cleanup(_ignoring(("EntityNotFoundException",), lambda: glue.delete_database(Name=database)))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": _TABLE,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}],
            "Location": f"s3://{bucket}/table/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_ignoring(("EntityNotFoundException",),
                             lambda: glue.delete_table(DatabaseName=database, Name=_TABLE)))

    role = ctx.unique_name("sim2real-crnp-role-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": account}}}],
    }), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role)))
    catalog = f"arn:aws:glue:{ctx.region}:{account}"
    iam.put_role_policy(RoleName=role, PolicyName="read-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartitions",
                        "glue:GetPartition", "glue:BatchGetPartition", "glue:GetSchemaVersion"],
             "Resource": [f"{catalog}:catalog", f"{catalog}:database/{database}",
                          f"{catalog}:table/{database}/{_TABLE}"]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/results/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }))
    ctx.on_cleanup(_ignoring(("NoSuchEntity",),
                             lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-table")))

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crnp-table-"),
        tableReference={"glue": {"databaseName": database, "tableName": _TABLE}},
        allowedColumns=["sku", "qty"],
        analysisMethod="DIRECT_JOB",
        tags=_TAG,
    )["configuredTable"]["id"]
    ctx.on_cleanup(_ignoring(("ResourceNotFoundException",),
                             lambda: cr.delete_configured_table(configuredTableIdentifier=table_id)))
    assert _ID.match(table_id), f"configured table id is not a UUID ({len(table_id)} chars)"
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedAnalyses": ["ANY_JOB"],
                                              "allowedAnalysisProviders": [account]}}},
    )

    # Control: the same template, role, table and request where both sides pay for job compute.
    paying_id, paying_template = _spark_member(ctx, cr, _JOB_PAYER, bucket, role_arn, table_id, account)
    started = _after_iam_settles(ctx, lambda: _start(cr, paying_id, paying_template, account))
    ctx.on_cleanup(lambda: _cancel_and_settle(ctx, cr, paying_id, started["id"]))
    assert _ID.match(started["id"]), f"protected job id is not a UUID ({len(started['id'])} chars)"
    assert started["membershipId"] == paying_id, "StartProtectedJob names another membership"
    assert _job_ids(cr, paying_id) == [started["id"]], "the started job is not the one job listed"

    declining_id, declining_template = _spark_member(
        ctx, cr, _NO_JOB_PAYER, bucket, role_arn, table_id, account)
    try:
        refused = _start(cr, declining_id, declining_template, account)
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        got = (status, err["Code"], err["Message"])
    else:
        ctx.on_cleanup(lambda: _cancel_and_settle(ctx, cr, declining_id, refused["id"]))
        raise AssertionError(f"StartProtectedJob without a job payer started a job ({refused['status']!r})")
    assert got == (400, "ValidationException", _NO_PAYER_MESSAGE), (
        f"StartProtectedJob without a job compute payer answered {got!r}"
    )

    assert _job_ids(cr, declining_id) == [], "a refused StartProtectedJob left a listed job"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
