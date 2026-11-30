"""start-id-mapping-job-unknown-workflow-not-found-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-id-mapping-job-unknown-workflow-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["entityresolution"]

_TAG = {"sim2real": "start-id-mapping-job-not-found"}
_TARGETS = "record_id,email_address\nt-100,kim.park@example.com\nt-200,lee.wong@example.org\n"
_SOURCES = "record_id,email_address\ns-1,kim.park@example.com\ns-2,nobody.else@example.net\n"
# The model's JobId pattern: 32 lowercase hex digits.
_JOB_ID = re.compile(r"[a-f0-9]{32}")
# Statuses after which a job reads nothing more; only cleanup waits on this set.
_SETTLED = ("SUCCEEDED", "FAILED")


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _retrying(fn, codes):
    """Call ``fn`` until it stops raising one of ``codes``: a just-created role becoming usable to
    the service, or the Region's single running-job slot coming free. Ten tries at most."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError("unreachable")


def _await_success(ctx, read, what):
    """Poll ``read()`` until its ``status`` is SUCCEEDED; FAILED, or the budget running low, raises."""
    pause = 2.0
    while True:
        state = read()
        if state["status"] == "SUCCEEDED":
            return state
        if state["status"] == "FAILED":
            raise AssertionError(f"{what} ended FAILED, expected SUCCEEDED: {state.get('errorDetails')}")
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            raise AssertionError(f"{what} still {state['status']!r} with {left:.0f}s of budget left")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _job_settled(job) -> bool:
    """Whether a started job reads nothing more: it reached a settled status, or it is gone with
    its deleted workflow."""
    if not job["settled"]:
        try:
            job["settled"] = job["read"]()["status"] in _SETTLED
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            job["settled"] = True
    return job["settled"]


def _settle(job):
    """Cleanup: wait, bounded, until a started job stops reading its inputs, so none is torn down
    under it."""
    pause = 2.0
    for _ in range(25):
        if _job_settled(job):
            return
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise RuntimeError(f"{job['what']} still running; its inputs are left in place")


def _after_jobs(started, undo):
    """A cleanup running ``undo()`` only once every started job has settled; otherwise it raises and
    leaves the resource to the running job."""

    def guarded() -> None:
        for job in started:
            if not _job_settled(job):
                raise RuntimeError(f"{job['what']} still running; a resource it reads is left in place")
        undo()

    return guarded


def _start(ctx, started, start, read, what):
    """Start a job and register, at once, the cleanup that waits for it to settle."""
    job_id = _retrying(start, ("AccessDeniedException", "ExceedsLimitException"))
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"{what} start returned jobId {job_id!r}, expected 32 lowercase hex digits"
    )
    job = {"id": job_id, "read": lambda: read(job_id), "what": what, "settled": False}
    started.append(job)
    ctx.on_cleanup(lambda: _settle(job))
    return job


def _bucket(ctx, s3, started, label):
    name = ctx.unique_name(f"sim2real-erim-{label}-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)
    ctx.on_cleanup(_after_jobs(started, _teardown(lambda: _empty_then_delete(s3, name), "NoSuchBucket")))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    return name


def _empty_then_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, started, data_bucket, result_bucket):
    role = ctx.unique_name("sim2real-erim-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "entityresolution.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_after_jobs(started, _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{data_bucket}", f"arn:aws:s3:::{data_bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{result_bucket}", f"arn:aws:s3:::{result_bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="erim-data", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _after_jobs(
            started,
            _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="erim-data"), "NoSuchEntity"),
        )
    )
    return arn


def _csv_table(ctx, glue, started, database, table, bucket):
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [
                    {"Name": "record_id", "Type": "string"},
                    {"Name": "email_address", "Type": "string"},
                ],
                "Location": f"s3://{bucket}/{table}/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(
        _after_jobs(
            started,
            _teardown(lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"),
        )
    )
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}"


def _gone(read, attempts=10):
    """``(code, message)`` of the refusal ``read`` gives once a delete has taken effect; a bounded
    poll, since a read may still answer briefly after the delete returns."""
    pause = 1.0
    for _ in range(attempts):
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"the deleted resource was still readable after {attempts} reads")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartIdMappingJob on a never-created or deleted ID mapping workflow is refused with
    ResourceNotFoundException. Second claim: on a live rule-based workflow targeting a run matching
    workflow it starts a job that SUCCEEDED with metrics of 2 input, 2 processed, 0 not processed."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    er = ctx.client("entityresolution")
    started: list[dict] = []
    data_bucket = _bucket(ctx, s3, started, "data")
    result_bucket = _bucket(ctx, s3, started, "out")
    s3.put_object(Bucket=data_bucket, Key="targets/part-0.csv", Body=_TARGETS.encode())
    s3.put_object(Bucket=data_bucket, Key="sources/part-0.csv", Body=_SOURCES.encode())
    role_arn = _service_role(ctx, ctx.client("iam"), started, data_bucket, result_bucket)

    database = ctx.unique_name("sim2real_erim_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database}, Tags=_TAG)
    ctx.on_cleanup(
        _after_jobs(started, _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    )
    target_table = _csv_table(ctx, glue, started, database, "targets", data_bucket)
    source_table = _csv_table(ctx, glue, started, database, "sources", data_bucket)

    schema = ctx.unique_name("sim2real-erim-schema-")
    er.create_schema_mapping(
        schemaName=schema,
        mappedInputFields=[
            {"fieldName": "record_id", "type": "UNIQUE_ID"},
            {"fieldName": "email_address", "type": "EMAIL_ADDRESS", "matchKey": "mail"},
        ],
        tags=_TAG,
    )
    ctx.on_cleanup(
        _after_jobs(
            started, _teardown(lambda: er.delete_schema_mapping(schemaName=schema), "ResourceNotFoundException")
        )
    )

    matching = ctx.unique_name("sim2real-erim-mw-")
    matching_arn = _retrying(
        lambda: er.create_matching_workflow(
            workflowName=matching,
            inputSourceConfig=[{"inputSourceARN": target_table, "schemaName": schema}],
            outputSourceConfig=[
                {
                    "outputS3Path": f"s3://{result_bucket}/resolved",
                    "output": [{"name": "record_id"}, {"name": "email_address"}],
                }
            ],
            resolutionTechniques={
                "resolutionType": "RULE_MATCHING",
                "ruleBasedProperties": {
                    "attributeMatchingModel": "ONE_TO_ONE",
                    "rules": [{"ruleName": "byMail", "matchingKeys": ["mail"]}],
                },
            },
            roleArn=role_arn,
            tags=_TAG,
        ),
        ("AccessDeniedException",),
    )["workflowArn"]
    expected_arn = f"arn:aws:entityresolution:{ctx.region}:{ctx.account}:matchingworkflow/{matching}"
    assert matching_arn == expected_arn, f"CreateMatchingWorkflow returned {matching_arn!r}, expected {expected_arn!r}"
    ctx.on_cleanup(
        _after_jobs(
            started,
            _teardown(lambda: er.delete_matching_workflow(workflowName=matching), "ResourceNotFoundException"),
        )
    )
    resolve_job = _start(
        ctx,
        started,
        lambda: er.start_matching_job(workflowName=matching)["jobId"],
        lambda jid: er.get_matching_job(workflowName=matching, jobId=jid),
        "matching job",
    )
    _await_success(ctx, resolve_job["read"], "matching job")
    resolve_job["settled"] = True

    mapping = ctx.unique_name("sim2real-erim-idmw-")
    er.create_id_mapping_workflow(
        workflowName=mapping,
        inputSourceConfig=[
            {"inputSourceARN": source_table, "schemaName": schema, "type": "SOURCE"},
            {"inputSourceARN": matching_arn, "type": "TARGET"},
        ],
        outputSourceConfig=[{"outputS3Path": f"s3://{result_bucket}/mapped"}],
        idMappingTechniques={
            "idMappingType": "RULE_BASED",
            "ruleBasedProperties": {
                "attributeMatchingModel": "ONE_TO_ONE",
                "recordMatchingModel": "ONE_SOURCE_TO_ONE_TARGET",
                "ruleDefinitionType": "TARGET",
                "rules": [{"ruleName": "byMail", "matchingKeys": ["mail"]}],
            },
        },
        roleArn=role_arn,
        tags=_TAG,
    )
    ctx.on_cleanup(
        _after_jobs(
            started,
            _teardown(lambda: er.delete_id_mapping_workflow(workflowName=mapping), "ResourceNotFoundException"),
        )
    )

    unknown = ctx.unique_name("sim2real-erim-absent-")
    got = _refusal(lambda: er.start_id_mapping_job(workflowName=unknown))
    expected = ("ResourceNotFoundException", "Workflow not found.")
    assert got == expected, f"StartIdMappingJob on a never-created workflow gave {got!r}, expected {expected!r}"
    got = _refusal(lambda: er.get_id_mapping_workflow(workflowName=unknown))
    expected = ("ResourceNotFoundException", "IdMappingWorkflow Not Found")
    assert got == expected, f"after the refused start, reading that name gave {got!r}, expected {expected!r}"

    mapping_job = _start(
        ctx,
        started,
        lambda: er.start_id_mapping_job(workflowName=mapping)["jobId"],
        lambda jid: er.get_id_mapping_job(workflowName=mapping, jobId=jid),
        "ID mapping job",
    )
    job_id = mapping_job["id"]
    listed: set[str] = set()
    pause = 1.0
    for _ in range(10):
        listed = {j["jobId"] for j in er.list_id_mapping_jobs(workflowName=mapping)["jobs"]}
        if job_id in listed:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert listed == {job_id}, f"ListIdMappingJobs lists {len(listed)} job(s), expected exactly the one started"
    final = _await_success(ctx, mapping_job["read"], "ID mapping job")
    mapping_job["settled"] = True
    metrics = final["metrics"]
    counts = (metrics["inputRecords"], metrics["totalRecordsProcessed"], metrics["recordsNotProcessed"])
    assert counts == (2, 2, 0), f"job read/processed/unprocessed {counts}, expected the 2 source rows all processed"

    er.delete_id_mapping_workflow(workflowName=mapping)
    got = _gone(lambda: er.get_id_mapping_workflow(workflowName=mapping))
    expected = ("ResourceNotFoundException", "IdMappingWorkflow Not Found")
    assert got == expected, f"reading the deleted workflow gave {got!r}, expected {expected!r}"
    got = _refusal(lambda: er.start_id_mapping_job(workflowName=mapping))
    expected = ("ResourceNotFoundException", "Workflow not found.")
    assert got == expected, f"StartIdMappingJob on the deleted workflow gave {got!r}, expected {expected!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
