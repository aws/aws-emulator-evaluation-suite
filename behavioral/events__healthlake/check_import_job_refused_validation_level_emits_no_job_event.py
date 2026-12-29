"""import-job-refused-validation-level-emits-no-job-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-job-refused-validation-level-emits-no-job-event"
GROUP = "eventing"
SERVICES = ["events", "healthlake"]

_ACTIVE_TIMEOUT_S = 1200.0
_JOB_TIMEOUT_S = 900.0
_DELETED_TIMEOUT_S = 900.0
_DELIVERY_TIMEOUT_S = 300.0
_ROLE_WAIT_S = 120.0
_LEVELS = "[minimal, structure-only, strict]"
_ID = re.compile(r"[0-9a-f]{32}")
# After the control's Completed event, keep reading this long for a late event of the refusal.
_LATE_DRAIN_S = 60.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read`` with backoff from 2 s until ``done`` holds on its answer."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _error(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"request was accepted, expected a refusal: {answer!r}")


def _datastore_status(healthlake, datastore_id: str) -> str:
    try:
        props = healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise
    return props["DatastoreStatus"]


def _delete_datastore(healthlake, datastore_id: str, budget_s: float) -> None:
    status = _wait_for(
        lambda: _datastore_status(healthlake, datastore_id),
        lambda s: s != "CREATING",
        budget_s,
        "a deletable datastore state",
    )
    if status in ("ACTIVE", "CREATE_FAILED"):
        healthlake.delete_fhir_datastore(DatastoreId=datastore_id)
    _wait_for(
        lambda: _datastore_status(healthlake, datastore_id),
        lambda s: s in ("DELETED", "GONE"),
        budget_s,
        "datastore deletion",
    )


def _wait_jobs_terminal(healthlake, datastore_id: str, budget_s: float) -> None:
    """Hold the datastore's deletion until none of its import jobs is still running."""
    def running():
        jobs = []
        token = None
        while True:
            page = healthlake.list_fhir_import_jobs(
                DatastoreId=datastore_id, **({"NextToken": token} if token else {})
            )
            jobs += [
                j["JobId"]
                for j in page["ImportJobPropertiesList"]
                if j["JobStatus"] in ("SUBMITTED", "QUEUED", "IN_PROGRESS")
            ]
            token = page.get("NextToken")
            if not token:
                return jobs

    try:
        _wait_for(running, lambda r: not r, budget_s, "import jobs terminal")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} object(s) not deleted: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _start_import(healthlake, request: dict, budget_s: float) -> str:
    """Start the job, waiting out a newly created role HealthLake cannot assume yet."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            return healthlake.start_fhir_import_job(**request)["JobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role surfaces as not assumable until IAM propagates it.
            pending = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException"
                and "not authorized to assume role" in err.get("Message", "")
            )
            if not pending or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("import job not accepted after 10 attempts while the role propagated")


def _drain(sqs, queue_url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:eventing",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """An import refused for an unknown ValidationLevel starts no job and emits no import job event.

    The same request at a listed level starts a job whose import job events name it and its input.
    Reference: https://docs.aws.amazon.com/healthlake/latest/devguide/monitoring-eventbridge.html
    """
    healthlake = ctx.client("healthlake")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real-xsvc import output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    bucket = ctx.unique_name("sim2real-xsvc-hlimp-").lower().replace("_", "-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-hlimp-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
            "AWS.SimpleQueueService.NonExistentQueue",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-hlimp-role-")
    ds_name = ctx.unique_name("sim2real-xsvc-hlimp-")
    created = healthlake.create_fhir_datastore(
        DatastoreName=ds_name,
        DatastoreTypeVersion="R4",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    datastore_id = created["DatastoreId"]
    datastore_arn = created["DatastoreArn"]
    ctx.on_cleanup(
        lambda i=datastore_id: _delete_datastore(healthlake, i, _cap(ctx, _DELETED_TIMEOUT_S))
    )
    assert _ID.fullmatch(datastore_id), f"DatastoreId {datastore_id!r} is not 32 hex characters"
    arn_form = rf"arn:aws:healthlake:{re.escape(ctx.region)}:{ctx.account}:datastore/fhir/{datastore_id}"
    assert re.fullmatch(arn_form, datastore_arn), f"DatastoreArn {datastore_arn!r}"
    # The rule exists from the create on, so it is live before any job starts.
    rule_name = ctx.unique_name("sim2real-xsvc-hlimp-r-")
    pattern = {
        "source": ["aws.healthlake"],
        "detail-type": [{"prefix": "Import Job"}],
        "detail": {"datastoreId": [datastore_id]},
    }
    rule_arn = events.put_rule(
        Name=rule_name,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda n=rule_name: events.delete_rule(Name=n), "ResourceNotFoundException")
    )
    queue_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(queue_policy)})
    put = events.put_targets(Rule=rule_name, Targets=[{"Id": "import-queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda n=rule_name: events.remove_targets(Rule=n, Ids=["import-queue"]),
            "ResourceNotFoundException",
        )
    )
    assert put["FailedEntryCount"] == 0, f"target not attached: {put['FailedEntries']!r}"


    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "healthlake.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnEquals": {"aws:SourceArn": datastore_arn},
                },
            }
        ],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["kms:DescribeKey", "kms:GenerateDataKey*"],
                "Resource": key_arn,
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="import-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="import-access"),
            "NoSuchEntity",
        )
    )
    # Runs before the role and datastore deletes: a running job still uses both.
    ctx.on_cleanup(
        lambda i=datastore_id: _wait_jobs_terminal(healthlake, i, _cap(ctx, _JOB_TIMEOUT_S))
    )

    props = _wait_for(
        lambda: healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"],
        lambda p: p["DatastoreStatus"] in ("ACTIVE", "CREATE_FAILED"),
        _cap(ctx, _ACTIVE_TIMEOUT_S),
        "datastore ACTIVE",
    )
    assert props["DatastoreStatus"] == "ACTIVE", f"datastore ended {props['DatastoreStatus']!r}"

    patient = {
        "resourceType": "Patient",
        "id": "eventsample-1",
        "name": [{"family": "Eventsample", "given": ["Ada"]}],
        "gender": "unknown",
    }
    s3.put_object(Bucket=bucket, Key="input/patient.ndjson", Body=(json.dumps(patient) + "\n").encode())
    input_uri = f"s3://{bucket}/input/"
    request = {
        "JobName": ctx.unique_name("sim2real-xsvc-hlimp-job-")[:64],
        "InputDataConfig": {"S3Uri": input_uri},
        "JobOutputDataConfig": {
            "S3Configuration": {"S3Uri": f"s3://{bucket}/output/", "KmsKeyId": key_arn}
        },
        "DataAccessRoleArn": role_arn,
        "DatastoreId": datastore_id,
    }

    # The refusal goes first, so the control job's events bound any event it could have caused.
    got = _error(lambda: healthlake.start_fhir_import_job(**request, ValidationLevel="lenient"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'validationLevel' failed to satisfy constraint: "
        f"Member must satisfy enum value set: {_LEVELS}",
    ), f"unexpected refusal {got!r}"

    job_id = _start_import(
        healthlake, {**request, "ValidationLevel": "structure-only"}, _cap(ctx, _ROLE_WAIT_S)
    )
    assert _ID.fullmatch(job_id) and job_id != datastore_id, (
        f"JobId {job_id!r} is not a 32 hex character id of its own"
    )
    job = _wait_for(
        lambda: healthlake.describe_fhir_import_job(DatastoreId=datastore_id, JobId=job_id)[
            "ImportJobProperties"
        ],
        lambda p: p["JobStatus"] in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED"),
        _cap(ctx, _JOB_TIMEOUT_S),
        "import job terminal",
    )
    assert job["JobStatus"] == "COMPLETED", f"control job ended {job['JobStatus']!r}: {job.get('Message')!r}"

    received: list[dict] = []
    deadline = time.monotonic() + _cap(ctx, _DELIVERY_TIMEOUT_S)

    def seen_control_completed() -> bool:
        return any(
            e["detail-type"] == "Import Job Completed" and e["detail"].get("jobId") == job_id
            for e in received
        )

    while not seen_control_completed() and time.monotonic() < deadline:
        received.extend(_drain(sqs, queue_url))
    # A late event of the refused request would arrive after the control's: keep reading.
    late_until = time.monotonic() + _cap(ctx, _LATE_DRAIN_S)
    while time.monotonic() < late_until:
        received.extend(_drain(sqs, queue_url))

    kinds = {e["detail-type"] for e in received}
    assert "Import Job Completed" in kinds, (
        f"control job's Completed event missing at the rule's queue; got {sorted(kinds)!r}"
    )
    job_ids = {e["detail"].get("jobId") for e in received}
    assert job_ids == {job_id}, (
        f"import job events name {len(job_ids)} job id(s); expected only the accepted job"
    )
    for event in received:
        kind = event["detail-type"]
        assert event["resources"] == [datastore_arn], f"{kind}: resources {event['resources']!r}"
        assert event["detail"]["datastoreId"] == datastore_id, (
            f"{kind}: datastoreId {event['detail']['datastoreId']!r}"
        )
        assert event["detail"]["inputDataConfig"] == {"s3Uri": input_uri}, (
            f"{kind}: inputDataConfig {event['detail']['inputDataConfig']!r}, sent {input_uri!r}"
        )

    listed = []
    token = None
    while True:
        page = healthlake.list_fhir_import_jobs(
            DatastoreId=datastore_id, **({"NextToken": token} if token else {})
        )
        listed += [j["JobId"] for j in page["ImportJobPropertiesList"]]
        token = page.get("NextToken")
        if not token:
            break
    assert set(listed) == {job_id}, (
        f"datastore lists {len(listed)} import job(s); expected only the accepted job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
