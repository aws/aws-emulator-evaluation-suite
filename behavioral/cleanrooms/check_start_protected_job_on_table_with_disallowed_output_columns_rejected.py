"""start-protected-job-on-table-with-disallowed-output-columns-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'start-protected-job-on-table-with-disallowed-output-columns-rejected'
GROUP = 'protected-jobs'
SERVICES = ['cleanrooms', 'glue', 'iam', 's3']

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DONE = ("SUCCESS", "FAILED", "CANCELLED")
_TABLE = "visits"
_CSV = "region,visitor\nnorth,a1\nsouth,b2\nnorth,c3\n"
_ENTRY = (
    "def entrypoint(context):\n"
    "    visits = context['referencedTables']['visits']\n"
    "    return {'results': {'per_region': visits.groupBy('region').count()}}\n"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _while_role_settles(fn):
    """Call ``fn``; a role created moments ago is refused until IAM has propagated it."""
    pause = 2.0
    for attempt in range(9):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower()
            if err["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 8 or not ("role" in text or "assume" in text or "bucket" in text):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("role never settled")


_UNREADABLE = ("One or more artifact locations are invalid or inaccessible. Verify the locations "
               "and your permissions, then try again.")


def _once_artifacts_readable(fn):
    """Call ``fn``; the template's script stays unreadable to a new role until IAM propagates it."""
    pause = 2.0
    for attempt in range(9):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ValidationException", _UNREADABLE) or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("artifacts never became readable")


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            res = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            assert not res.get("Errors"), f"object deletes failed: {res['Errors']!r}"
    s3.delete_bucket(Bucket=bucket)


def _retire(cr, collab_id: str, joined: list) -> None:
    """Deleting the collaboration ends the creator's membership, which can then be removed."""
    cr.delete_collaboration(collaborationIdentifier=collab_id)
    for membership_id in joined:
        _drop_membership(cr, membership_id)


def _drop_membership(cr, membership_id: str) -> None:
    deadline = time.monotonic() + 60
    while True:
        try:
            state = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state != "ACTIVE":
            break
        assert time.monotonic() < deadline, "membership stayed ACTIVE after its collaboration was deleted"
        time.sleep(2)
    _teardown(lambda: cr.delete_membership(membershipIdentifier=membership_id),
              "ResourceNotFoundException")()


def _halt_job(ctx, cr, membership_id: str, job_id: str) -> None:
    """Cancel the job unless it already ended, then wait for a terminal status."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(60.0, min(600.0, left - 30.0))
    deadline = time.monotonic() + budget
    asked = False
    while True:
        job = cr.get_protected_job(membershipIdentifier=membership_id,
                                   protectedJobIdentifier=job_id)["protectedJob"]
        if job["status"] in _DONE:
            return
        if not asked and job["status"] != "CANCELLING":
            cr.update_protected_job(membershipIdentifier=membership_id,
                                    protectedJobIdentifier=job_id, targetStatus="CANCELLED")
            asked = True
        assert time.monotonic() < deadline, f"job still {job['status']!r} after {budget:.0f}s"
        time.sleep(2)


def _job_ids(cr, membership_id: str) -> list:
    ids = []
    for page in cr.get_paginator("list_protected_jobs").paginate(membershipIdentifier=membership_id):
        ids.extend(j["id"] for j in page["protectedJobs"])
    return ids


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A table whose custom rule allows any query and any job but sets disallowedOutputColumns
    refuses StartProtectedJob with ValidationException; once the control is dropped the job starts.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/custom-considerations.html
    """
    cr = ctx.client("cleanrooms")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    account = ctx.account
    region = ctx.region
    mark = {"sim2real": CHECK}

    role_name = ctx.unique_name("sim2real-crdoc-")
    bucket = ctx.unique_name("sim2real-crdoc-").lower()
    db = ctx.unique_name("sim2real_crdoc_").replace("-", "_").lower()

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{account}:role/{re.escape(role_name)}", role_arn), (
        f"role ARN has an unexpected form (length {len(role_arn)})")
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartitions",
                    "glue:GetPartition", "glue:BatchGetPartition"],
         "Resource": [f"arn:aws:glue:{region}:{account}:catalog",
                      f"arn:aws:glue:{region}:{account}:database/{db}",
                      f"arn:aws:glue:{region}:{account}:table/{db}/{_TABLE}"]},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
         "Resource": [f"arn:aws:s3:::{bucket}/data/*", f"arn:aws:s3:::{bucket}/script/*"]},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/results/*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="table-and-results",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="table-and-results"),
        "NoSuchEntity"))

    bucket_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="data/visits.csv", Body=_CSV.encode())
    s3.put_object(Bucket=bucket, Key="script/per_region.py", Body=_ENTRY.encode(),
                  ChecksumAlgorithm="SHA256")

    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": _TABLE,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "region", "Type": "string"}, {"Name": "visitor", "Type": "string"}],
            "Location": f"s3://{bucket}/data/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })

    pay = {"queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": True}}
    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crdoc-"), description="sql and job on one table",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RUN_JOB", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="analyst", creatorPaymentConfiguration=pay,
        queryLogStatus="DISABLED", jobLogStatus="DISABLED", analyticsEngine="SPARK", tags=mark,
    )["collaboration"]["id"]
    joined: list = []
    ctx.on_cleanup(_teardown(lambda: _retire(cr, collab_id, joined), "ResourceNotFoundException"))
    assert re.fullmatch(_ID, collab_id), f"collaboration id has length {len(collab_id)}, not a UUID"

    membership_id = _while_role_settles(lambda: cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", jobLogStatus="DISABLED",
        paymentConfiguration=pay,
        defaultJobResultConfiguration={
            "outputConfiguration": {"s3": {"bucket": bucket, "keyPrefix": "results",
                                           "resultFormat": "CSV"}},
            "roleArn": role_arn},
        tags=mark,
    ))["membership"]["id"]
    joined.append(membership_id)
    assert re.fullmatch(_ID, membership_id), f"membership id has length {len(membership_id)}"

    template = _while_role_settles(lambda: cr.create_analysis_template(
        membershipIdentifier=membership_id, name="per_region", format="PYSPARK_2_0",
        source={"artifacts": {"entryPoint": {"location": {"bucket": bucket,
                                                          "key": "script/per_region.py"}},
                              "roleArn": role_arn}},
        schema={"referencedTables": [_TABLE]}, tags=mark,
    ))["analysisTemplate"]
    template_id = template["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_analysis_template(membershipIdentifier=membership_id,
                                            analysisTemplateIdentifier=template_id),
        "ResourceNotFoundException"))
    template_arn = template["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cleanrooms:{re.escape(region)}:{account}:membership/{membership_id}"
        rf"/analysistemplate/{template_id}", template_arn), "analysis template ARN has an unexpected form"

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crdoc-"),
        tableReference={"glue": {"databaseName": db, "tableName": _TABLE}},
        allowedColumns=["region", "visitor"], analysisMethod="MULTIPLE",
        selectedAnalysisMethods=["DIRECT_QUERY", "DIRECT_JOB"], tags=mark,
    )["configuredTable"]["id"]
    ctx.on_cleanup(_teardown(lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, table_id), f"configured table id has length {len(table_id)}"

    guarded = {"allowedAnalyses": ["ANY_QUERY", "ANY_JOB"],
               "allowedAnalysisProviders": [account],
               "disallowedOutputColumns": ["visitor"]}
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": guarded}})
    rule = cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM")["analysisRule"]
    assert rule["policy"]["v1"]["custom"].get("disallowedOutputColumns") == ["visitor"], (
        f"the stored rule is {rule['policy']!r}, expected disallowedOutputColumns ['visitor']")

    assoc_id = _while_role_settles(lambda: cr.create_configured_table_association(
        name=_TABLE, membershipIdentifier=membership_id, configuredTableIdentifier=table_id,
        roleArn=role_arn, tags=mark,
    ))["configuredTableAssociation"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_configured_table_association(
            membershipIdentifier=membership_id, configuredTableAssociationIdentifier=assoc_id),
        "ResourceNotFoundException"))

    def start():
        return cr.start_protected_job(
            type="PYSPARK", membershipIdentifier=membership_id,
            jobParameters={"analysisTemplateArn": template_arn},
            computeConfiguration={"worker": {"type": "CR.1X", "number": 4}})

    # A job that is wrongly accepted is still cancelled before the table goes.
    started: list = []
    ctx.on_cleanup(lambda: [_halt_job(ctx, cr, membership_id, j) for j in started])

    def start_tracked():
        job = start()["protectedJob"]
        started.append(job["id"])
        return job

    got = _refusal(lambda: _once_artifacts_readable(start_tracked))
    control = "disallowedOutputColumns"
    expected = ("ValidationException",
                f"The job can't be processed because referenced tables don't allow {control} "
                f"settings. Remove {control} from the tables and try again.")
    assert got == expected, (
        f"StartProtectedJob over a table with SQL-only controls answered {got!r}")
    assert _job_ids(cr, membership_id) == [], "a refused job still appears in ListProtectedJobs"

    open_rule = {"allowedAnalyses": ["ANY_QUERY", "ANY_JOB"], "allowedAnalysisProviders": [account]}
    cr.update_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": open_rule}})

    job = _once_artifacts_readable(start_tracked)
    job_id = job["id"]
    assert re.fullmatch(_ID, job_id), f"protected job id has length {len(job_id)}"
    assert job["status"] in ("SUBMITTED", "STARTED", "SUCCESS"), (
        f"the accepted job reports {job['status']!r}")
    assert job["jobParameters"]["analysisTemplateArn"] == template_arn, (
        f"the accepted job runs {job['jobParameters']!r}")
    listed = _job_ids(cr, membership_id)
    deadline = time.monotonic() + 60
    while True:
        if listed == [job_id] or time.monotonic() > deadline:
            break
        time.sleep(2)
        listed = _job_ids(cr, membership_id)
    assert listed == [job_id], (
        f"ListProtectedJobs lists {len(listed)} job(s), expected only the accepted one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
