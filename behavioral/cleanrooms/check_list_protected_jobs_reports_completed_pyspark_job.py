"""list-protected-jobs-reports-completed-pyspark-job."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-protected-jobs-reports-completed-pyspark-job"
GROUP = "data-plane"
SERVICES = ["cleanrooms"]

_JOB_BUDGET_S = 1200
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TABLE_ALIAS = "ledger"
_ROWS = [("apple", 12), ("pear", 31), ("plum", 7), ("fig", 44)]
_THRESHOLD = 20
_SCRIPT = f"""
def entrypoint(context):
    ledger = context["referencedTables"]["{_TABLE_ALIAS}"]
    kept = ledger.filter(ledger.amount > {_THRESHOLD}).select("item", "amount")
    return {{"results": {{"kept": kept}}}}
"""


def _wait_s(ctx, floor: float, cap: float) -> float:
    """A wait bounded by what the runner leaves the check, never below ``floor``."""
    left = ctx.time_left()
    return max(floor, min(cap, (left if left is not None else cap) - 30))


def _swallow(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_first_use(fn):
    """``fn()``, retried while a role created moments ago has not yet propagated."""
    delay = 2.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException"
                and exc.response.get("reason") == "IAM_SYNCHRONIZATION_DELAY"
            )
            if not pending or attempt >= 10:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _new_bucket(ctx, s3, prefix: str, versioned: bool) -> str:
    name = ctx.unique_name(prefix).lower().replace("_", "-")[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_swallow(lambda b=name: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _list_jobs(cr, membership_id: str, **filters) -> list[dict]:
    jobs: list[dict] = []
    pages = cr.get_paginator("list_protected_jobs").paginate(
        membershipIdentifier=membership_id, **filters
    )
    for page in pages:
        jobs.extend(page["protectedJobs"])
    return jobs


def _poll_job(ctx, cr, membership_id: str, job_id: str) -> dict:
    """The job once it reads SUCCESS; raises when the wait runs out first."""
    deadline = time.monotonic() + _wait_s(ctx, 60, _JOB_BUDGET_S)
    while True:
        job = cr.get_protected_job(
            membershipIdentifier=membership_id, protectedJobIdentifier=job_id
        )["protectedJob"]
        if job["status"] == "SUCCESS":
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"protected job {job['status']!r}, not SUCCESS, when the wait ran out: "
                f"{job.get('error')!r}"
            )
        time.sleep(2)


def _result_rows(s3, bucket: str, prefix: str) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys += [o["Key"] for o in page.get("Contents", []) if o["Key"].endswith(".csv")]
    assert keys, f"no CSV result object under s3://{bucket}/{prefix}"
    for key in keys:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        reader = csv.DictReader(io.StringIO(body))
        rows += [(r["item"], int(r["amount"])) for r in reader]
    return sorted(rows)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """A PySpark job run on the membership's own table is listed by ListProtectedJobs with its
    membership, receiver and SUCCESS status, matches only the SUCCESS status filter, and writes
    exactly the rows its script keeps to the result bucket.
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cr = ctx.client("cleanrooms")
    account = ctx.client("sts").get_caller_identity()["Account"]

    source_bucket = _new_bucket(ctx, s3, "sim2real-crj-src-", versioned=True)
    result_bucket = _new_bucket(ctx, s3, "sim2real-crj-out-", versioned=False)
    table_csv = "item,amount\n" + "".join(f"{i},{a}\n" for i, a in _ROWS)
    s3.put_object(Bucket=source_bucket, Key="ledger/rows.csv", Body=table_csv.encode())
    script = s3.put_object(
        Bucket=source_bucket, Key="code/job.py", Body=_SCRIPT.encode(), ChecksumAlgorithm="SHA256"
    )
    assert script.get("VersionId"), f"versioned bucket returned no VersionId; response keys {sorted(script)!r}"

    database = ctx.unique_name("sim2real_crj_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_swallow(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": "ledger_rows",
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [{"Name": "item", "Type": "string"}, {"Name": "amount", "Type": "int"}],
                "Location": f"s3://{source_bucket}/ledger/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_swallow(
        lambda: glue.delete_table(DatabaseName=database, Name="ledger_rows"),
        "EntityNotFoundException",
    ))

    role_name = ctx.unique_name("sim2real-crj-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cleanrooms.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    glue_arn = f"arn:aws:glue:{ctx.region}:{account}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable",
                           "glue:GetTables", "glue:GetPartition", "glue:GetPartitions",
                           "glue:BatchGetPartition"],
                "Resource": [f"{glue_arn}:catalog", f"{glue_arn}:database/{database}",
                             f"{glue_arn}:table/{database}/ledger_rows"],
            },
            {"Effect": "Allow", "Action": ["glue:GetSchema", "glue:GetSchemaVersion"],
             "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": f"arn:aws:s3:::{source_bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": f"arn:aws:s3:::{result_bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{source_bucket}", f"arn:aws:s3:::{result_bucket}"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_swallow(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-access"), "NoSuchEntity"
    ))

    collaboration = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crj-collab-"),
        description="single member spark collaboration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RUN_JOB", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="analyst",
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        analyticsEngine="SPARK",
        creatorPaymentConfiguration={
            "queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": True},
        },
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collaboration["id"]
    assert _UUID.match(collab_id), f"collaboration id is not a UUID ({len(collab_id)} chars)"
    # The creator's ACTIVE membership cannot be deleted on its own; deleting the
    # collaboration removes it.
    ctx.on_cleanup(_swallow(
        lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
        "ResourceNotFoundException",
    ))

    membership = _retry_first_use(lambda: cr.create_membership(
        collaborationIdentifier=collab_id,
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        defaultJobResultConfiguration={
            "outputConfiguration": {"s3": {"bucket": result_bucket, "keyPrefix": "jobs"}},
            "roleArn": role_arn,
        },
        paymentConfiguration={
            "queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": True},
        },
        tags={"sim2real": CHECK},
    )["membership"])
    membership_id = membership["id"]
    membership_arn = membership["arn"]
    assert _UUID.match(membership_id), f"membership id is not a UUID ({len(membership_id)} chars)"
    assert membership_arn == f"arn:aws:cleanrooms:{ctx.region}:{account}:membership/{membership_id}", (
        "membership ARN does not name this account, Region and membership id"
    )

    table = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crj-table-"),
        tableReference={"glue": {"databaseName": database, "tableName": "ledger_rows"}},
        allowedColumns=["item", "amount"],
        analysisMethod="DIRECT_JOB",
        tags={"sim2real": CHECK},
    )["configuredTable"]
    table_id = table["id"]
    assert _UUID.match(table_id), f"configured table id is not a UUID ({len(table_id)} chars)"
    ctx.on_cleanup(_swallow(
        lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
        "ResourceNotFoundException",
    ))
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {
            "allowedAnalyses": ["ANY_JOB"], "allowedAnalysisProviders": [account],
        }}},
    )

    association = _retry_first_use(lambda: cr.create_configured_table_association(
        name=_TABLE_ALIAS,
        membershipIdentifier=membership_id,
        configuredTableIdentifier=table_id,
        roleArn=role_arn,
        tags={"sim2real": CHECK},
    )["configuredTableAssociation"])
    assoc_id = association["id"]
    assert _UUID.match(assoc_id), f"association id is not a UUID ({len(assoc_id)} chars)"
    ctx.on_cleanup(_swallow(
        lambda: cr.delete_configured_table_association(
            membershipIdentifier=membership_id, configuredTableAssociationIdentifier=assoc_id
        ),
        "ResourceNotFoundException",
    ))
    cr.create_configured_table_association_analysis_rule(
        membershipIdentifier=membership_id,
        configuredTableAssociationIdentifier=assoc_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedResultReceivers": [account]}}},
    )

    template = _retry_first_use(lambda: cr.create_analysis_template(
        membershipIdentifier=membership_id,
        name="keep_large_amounts",
        format="PYSPARK_2_0",
        source={"artifacts": {
            "entryPoint": {"location": {"bucket": source_bucket, "key": "code/job.py"}},
            "roleArn": role_arn,
        }},
        schema={"referencedTables": [_TABLE_ALIAS]},
        tags={"sim2real": CHECK},
    )["analysisTemplate"])
    template_id = template["id"]
    assert _UUID.match(template_id), f"analysis template id is not a UUID ({len(template_id)} chars)"
    template_arn = template["arn"]
    assert template_arn == f"{membership_arn}/analysistemplate/{template_id}", (
        "analysis template ARN is not the membership ARN plus /analysistemplate/<id>"
    )
    ctx.on_cleanup(_swallow(
        lambda: cr.delete_analysis_template(
            membershipIdentifier=membership_id, analysisTemplateIdentifier=template_id
        ),
        "ResourceNotFoundException",
    ))

    assert _list_jobs(cr, membership_id) == [], "a new membership already lists protected jobs"

    started = _retry_first_use(lambda: cr.start_protected_job(
        type="PYSPARK",
        membershipIdentifier=membership_id,
        jobParameters={"analysisTemplateArn": template_arn},
        resultConfiguration={"outputConfiguration": {"member": {"accountId": account}}},
        computeConfiguration={"worker": {"type": "CR.1X", "number": 4}},
    )["protectedJob"])
    job_id = started["id"]
    assert _UUID.match(job_id), f"protected job id is not a UUID ({len(job_id)} chars)"
    assert started["membershipId"] == membership_id, "StartProtectedJob names another membership than the caller's"
    assert started["status"] in ("SUBMITTED", "STARTED"), f"new job status: {started['status']!r}"

    finished = _poll_job(ctx, cr, membership_id, job_id)

    listed = [j for j in _list_jobs(cr, membership_id) if j["id"] == job_id]
    assert len(listed) == 1, f"ListProtectedJobs lists the job {len(listed)} times, expected once"
    summary = listed[0]
    assert summary["membershipId"] == membership_id, "the job summary names another membershipId"
    assert summary["membershipArn"] == membership_arn, "the job summary names another membershipArn"
    assert summary["status"] == "SUCCESS", f"summary status: {summary['status']!r}"
    assert summary["createTime"] == finished["createTime"], (
        f"summary createTime {summary['createTime']!r} != job {finished['createTime']!r}"
    )
    receivers = summary["receiverConfigurations"]
    assert [r["analysisType"] for r in receivers] == ["DIRECT_ANALYSIS"], (
        f"receiver analysis types: {[r.get('analysisType') for r in receivers]!r}"
    )
    receiver_ids = receivers[0]["configurationDetails"]["directAnalysisConfigurationDetails"][
        "receiverAccountIds"
    ]
    assert receiver_ids == [account], f"receiver accounts are not exactly this account: {len(receiver_ids)}"

    succeeded = [j["id"] for j in _list_jobs(cr, membership_id, status="SUCCESS")]
    failed = [j["id"] for j in _list_jobs(cr, membership_id, status="FAILED")]
    assert succeeded == [job_id], f"status=SUCCESS lists {len(succeeded)} job(s), expected only this one"
    assert failed == [], f"status=FAILED lists {len(failed)} job(s), expected none"

    expected = sorted((i, a) for i, a in _ROWS if a > _THRESHOLD)
    got = _result_rows(s3, result_bucket, "jobs")
    assert got == expected, f"result rows {got!r} != rows the script keeps {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
