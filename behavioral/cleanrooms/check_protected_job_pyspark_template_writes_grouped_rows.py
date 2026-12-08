"""protected-job-pyspark-template-writes-grouped-rows."""
from __future__ import annotations

import csv
import io
import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'protected-job-pyspark-template-writes-grouped-rows'
GROUP = 'protected-jobs'
SERVICES = ['cleanrooms', 'glue', 'iam', 's3']

_JOB_WAIT_S = 1500
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = {"SUCCESS", "FAILED", "CANCELLED"}

_ROWS = "kind,amount\napple,3\npear,5\napple,7\nplum,1\napple,2\n"

_SCRIPT = (
    "def entrypoint(context):\n"
    "    produce = context['referencedTables']['produce']\n"
    "    totals = produce.groupBy('kind').count().orderBy('kind')\n"
    "    return {'results': {'kind_totals': totals}}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_iam_ready(fn):
    """Call ``fn``, retrying a bounded number of times while a new role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            msg = err.get("Message", "").lower()
            reason = exc.response.get("reason", "")
            settling = err["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in msg or "assume" in msg or "s3 bucket" in msg or reason == "IAM_SYNCHRONIZATION_DELAY"
            )
            if not settling or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _empty_versioned_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            assert not out.get("Errors"), f"object deletes failed: {out['Errors']!r}"
    s3.delete_bucket(Bucket=bucket)


def _delete_collaboration(cr, collab_id: str, gone: set) -> None:
    """Delete the collaboration once; deleting it also ends the creator's membership."""
    if collab_id in gone:
        return
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    gone.add(collab_id)


def _end_membership(cr, collab_id: str, membership_id: str, gone: set) -> None:
    """The creator's membership cannot be deleted while ACTIVE; deleting the collaboration ends it."""
    _delete_collaboration(cr, collab_id, gone)
    try:
        status = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    assert status != "ACTIVE", f"membership reads {status!r} after its collaboration was deleted"


def _settle_job(cr, membership_id: str, job_id: str, budget_s: float) -> dict:
    """Poll GetProtectedJob until the job reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        job = cr.get_protected_job(
            membershipIdentifier=membership_id, protectedJobIdentifier=job_id
        )["protectedJob"]
        if job["status"] in _TERMINAL:
            return job
        assert time.monotonic() < deadline, (
            f"protected job still {job['status']!r} after {budget_s:.0f}s"
        )
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _stop_job(cr, membership_id: str, job_id: str, budget_s: float) -> None:
    """Cancel the job if it is still running, then wait until it is terminal."""
    job = cr.get_protected_job(
        membershipIdentifier=membership_id, protectedJobIdentifier=job_id
    )["protectedJob"]
    if job["status"] not in _TERMINAL and job["status"] != "CANCELLING":
        cr.update_protected_job(
            membershipIdentifier=membership_id, protectedJobIdentifier=job_id,
            targetStatus="CANCELLED",
        )
    _settle_job(cr, membership_id, job_id, budget_s)


def _shaped(value: str, pattern: str, what: str) -> str:
    """Require ``value`` to match ``pattern`` in full; the failure reports the shape, not the value."""
    assert re.fullmatch(pattern, value), f"{what} does not have the documented shape (length {len(value)})"
    return value


def _wait_budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(60.0, min(ceiling, left - 120.0))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A PySpark protected job runs the template's script over its own Glue table and settles on
    SUCCESS; the result location under the membership's job output holds exactly the grouped rows.
    """
    cr = ctx.client("cleanrooms")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    label = {"sim2real": CHECK}

    role_name = ctx.unique_name("sim2real-behav-crjob-")
    bucket = ctx.unique_name("sim2real-behav-crjob-").lower()
    database = ctx.unique_name("sim2real_behav_crjob_").replace("-", "_").lower()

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
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    _shaped(role_arn, rf"arn:aws:iam::{account}:role/{re.escape(role_name)}", "role ARN")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable",
                           "glue:GetTables", "glue:GetPartition", "glue:GetPartitions",
                           "glue:BatchGetPartition"],
                "Resource": [
                    f"arn:aws:glue:{ctx.region}:{account}:catalog",
                    f"arn:aws:glue:{ctx.region}:{account}:database/{database}",
                    f"arn:aws:glue:{ctx.region}:{account}:table/{database}/*",
                ],
            },
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject"],
             "Resource": f"arn:aws:s3:::{bucket}/produce/*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/code/*"},
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/output/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-access"),
        "NoSuchEntity",
    ))

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="produce/rows.csv", Body=_ROWS.encode())
    s3.put_object(Bucket=bucket, Key="code/kind_totals.py", Body=_SCRIPT.encode(),
                  ChecksumAlgorithm="SHA256")

    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "produce",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "kind", "Type": "string"}, {"Name": "amount", "Type": "int"}],
            "Location": f"s3://{bucket}/produce/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crjob-"),
        description="single member pyspark job",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RUN_JOB", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="job owner",
        creatorPaymentConfiguration={"queryCompute": {"isResponsible": True},
                                     "jobCompute": {"isResponsible": True}},
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        analyticsEngine="SPARK",
        tags=label,
    )["collaboration"]["id"]
    _shaped(collab_id, _UUID.pattern, "collaboration id")
    deleted: set = set()
    ctx.on_cleanup(lambda: _delete_collaboration(cr, collab_id, deleted))

    membership = _until_iam_ready(lambda: cr.create_membership(
        collaborationIdentifier=collab_id,
        queryLogStatus="DISABLED",
        jobLogStatus="DISABLED",
        paymentConfiguration={"queryCompute": {"isResponsible": True},
                              "jobCompute": {"isResponsible": True}},
        defaultJobResultConfiguration={
            "outputConfiguration": {"s3": {"bucket": bucket, "keyPrefix": "output",
                                           "resultFormat": "CSV"}},
            "roleArn": role_arn,
        },
        tags=label,
    ))["membership"]
    membership_id = _shaped(membership["id"], _UUID.pattern, "membership id")
    _shaped(membership["arn"],
            rf"arn:aws:cleanrooms:{ctx.region}:{account}:membership/{membership_id}",
            "membership ARN")
    ctx.on_cleanup(lambda: _end_membership(cr, collab_id, membership_id, deleted))

    template = _until_iam_ready(lambda: cr.create_analysis_template(
        membershipIdentifier=membership_id,
        name="kind_totals",
        format="PYSPARK_2_0",
        source={"artifacts": {
            "entryPoint": {"location": {"bucket": bucket, "key": "code/kind_totals.py"}},
            "roleArn": role_arn,
        }},
        schema={"referencedTables": ["produce"]},
        tags=label,
    ))["analysisTemplate"]
    _shaped(template["id"], _UUID.pattern, "analysis template id")
    template_arn = _shaped(
        template["arn"],
        rf"arn:aws:cleanrooms:{ctx.region}:{account}:membership/{membership_id}"
        rf"/analysistemplate/{template['id']}",
        "analysis template ARN",
    )
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_analysis_template(membershipIdentifier=membership_id,
                                            analysisTemplateIdentifier=template["id"]),
        "ResourceNotFoundException",
    ))

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-behav-crjob-"),
        tableReference={"glue": {"databaseName": database, "tableName": "produce"}},
        allowedColumns=["kind", "amount"],
        analysisMethod="DIRECT_JOB",
        tags=label,
    )["configuredTable"]["id"]
    _shaped(table_id, _UUID.pattern, "configured table id")
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
        "ResourceNotFoundException",
    ))
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {"allowedAnalyses": [template_arn]}}},
    )
    assoc_id = _until_iam_ready(lambda: cr.create_configured_table_association(
        name="produce",
        membershipIdentifier=membership_id,
        configuredTableIdentifier=table_id,
        roleArn=role_arn,
        tags=label,
    ))["configuredTableAssociation"]["id"]
    _shaped(assoc_id, _UUID.pattern, "configured table association id")
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_configured_table_association(
            membershipIdentifier=membership_id, configuredTableAssociationIdentifier=assoc_id),
        "ResourceNotFoundException",
    ))

    started = cr.start_protected_job(
        type="PYSPARK",
        membershipIdentifier=membership_id,
        jobParameters={"analysisTemplateArn": template_arn},
        computeConfiguration={"worker": {"type": "CR.1X", "number": 4}},
    )["protectedJob"]
    job_id = _shaped(started["id"], _UUID.pattern, "protected job id")
    ctx.on_cleanup(lambda: _stop_job(cr, membership_id, job_id, _wait_budget(ctx, 600)))
    assert started["membershipId"] == membership_id, (
        f"started job names membership {started['membershipId']!r}"
    )
    assert started["membershipArn"] == membership["arn"], (
        f"started job membershipArn {started['membershipArn']!r} != {membership['arn']!r}"
    )
    assert started["jobParameters"]["analysisTemplateArn"] == template_arn, (
        f"started job echoes template {started['jobParameters']!r}"
    )
    assert started["status"] in ("SUBMITTED", "STARTED", "SUCCESS"), (
        f"a just-started job reports {started['status']!r}"
    )

    job = _settle_job(cr, membership_id, job_id, _wait_budget(ctx, _JOB_WAIT_S))
    assert job["status"] == "SUCCESS", (
        f"job settled on {job['status']!r}, error {job.get('error')!r}"
    )
    assert job["id"] == job_id, f"GetProtectedJob returned id of shape len {len(job['id'])}"
    worker = job["computeConfiguration"]["worker"]
    assert (worker["type"], worker["number"]) == ("CR.1X", 4), (
        f"job compute configuration {job['computeConfiguration']!r}"
    )
    out_cfg = job["resultConfiguration"]["outputConfiguration"]["s3"]
    assert out_cfg["bucket"] == bucket, f"job output bucket {out_cfg!r}"
    location = urlparse(job["result"]["output"]["s3"]["location"])
    assert location.scheme == "s3" and location.netloc == bucket, (
        f"job result location {job['result']['output']['s3']['location']!r}"
    )
    prefix = location.path.lstrip("/")
    assert prefix.startswith("output/"), f"result prefix {prefix!r} is outside the key prefix"

    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=f"{prefix.rstrip('/')}/kind_totals/")
        for o in page.get("Contents", [])
    ]
    parts = [k for k in keys if k.rsplit("/", 1)[-1].startswith("part-")]
    assert parts, f"no part file under the kind_totals result folder; keys {keys!r}"
    rows = []
    for key in parts:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        rows.extend(r for r in csv.reader(io.StringIO(body)) if r)
    header = [r for r in rows if r == ["kind", "count"]]
    data = sorted(r for r in rows if r != ["kind", "count"])
    assert data == [["apple", "3"], ["pear", "1"], ["plum", "1"]], (
        f"result rows {rows!r}"
    )
    assert len(header) == len(parts), f"each part file carries one header row; rows {rows!r}"

    listed = {
        j["id"]: j["status"]
        for page in cr.get_paginator("list_protected_jobs").paginate(
            membershipIdentifier=membership_id)
        for j in page["protectedJobs"]
    }
    assert listed.get(job_id) == "SUCCESS", f"ListProtectedJobs shows {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
