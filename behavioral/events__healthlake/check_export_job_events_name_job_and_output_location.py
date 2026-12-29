"""export-job-events-name-job-and-output-location."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import botocore.auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-job-events-name-job-and-output-location"
GROUP = "eventing"
SERVICES = ["events", "healthlake"]

_ACTIVE_TIMEOUT_S = 1200.0
_JOB_TIMEOUT_S = 900.0
_DELETED_TIMEOUT_S = 900.0
_DELIVERY_TIMEOUT_S = 300.0
_ROLE_WAIT_S = 120.0
_FAMILY = "Exportevent"
_ID = re.compile(r"[0-9a-f]{32}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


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


def _export_jobs(healthlake, datastore_id: str) -> list[dict]:
    jobs, token = [], None
    while True:
        page = healthlake.list_fhir_export_jobs(
            DatastoreId=datastore_id, **({"NextToken": token} if token else {})
        )
        jobs += page["ExportJobPropertiesList"]
        token = page.get("NextToken")
        if not token:
            return jobs


def _wait_exports_terminal(healthlake, datastore_id: str, budget_s: float) -> None:
    """Hold the role and datastore deletes until no export job of the datastore still runs."""
    try:
        _wait_for(
            lambda: [
                j["JobId"]
                for j in _export_jobs(healthlake, datastore_id)
                if j["JobStatus"] in ("SUBMITTED", "QUEUED", "IN_PROGRESS")
            ],
            lambda running: not running,
            budget_s,
            "export jobs terminal",
        )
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


def _fhir_post(ctx, url: str, resource: dict) -> tuple[int, object]:
    """POST one resource to the datastore's FHIR endpoint, signed with the run's credentials."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    body = json.dumps(resource).encode()
    headers = {"Content-Type": "application/fhir+json", "Accept": "application/fhir+json"}
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    botocore.auth.SigV4Auth(creds, "healthlake", ctx.region).add_auth(signed)
    target, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, data=body, headers={**dict(signed.headers), **route_headers}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")[:500]


def _start_export(healthlake, request: dict, budget_s: float) -> str:
    """Start the job, waiting out a newly created role HealthLake cannot assume yet."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            return healthlake.start_fhir_export_job(**request)["JobId"]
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
    raise AssertionError("export job not accepted after 10 attempts while the role propagated")


def _drain(sqs, queue_url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """Export job events, the Completed one among them, name the job, datastore and S3 output URI.

    The URI they carry is where the exported NDJSON holding the stored Patient lands.
    Reference: https://docs.aws.amazon.com/healthlake/latest/devguide/monitoring-eventbridge.html
    """
    healthlake = ctx.client("healthlake")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real-xsvc export output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    bucket = ctx.unique_name("sim2real-xsvc-hlexp-").lower().replace("_", "-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-hlexp-q-"), tags={"sim2real": CHECK}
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

    created = healthlake.create_fhir_datastore(
        DatastoreName=ctx.unique_name("sim2real-xsvc-hlexp-"),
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
    rule_name = ctx.unique_name("sim2real-xsvc-hlexp-r-")
    pattern = {
        "source": ["aws.healthlake"],
        "detail-type": [{"prefix": "Export Job"}],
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
    put = events.put_targets(Rule=rule_name, Targets=[{"Id": "export-queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda n=rule_name: events.remove_targets(Rule=n, Ids=["export-queue"]),
            "ResourceNotFoundException",
        )
    )
    assert put["FailedEntryCount"] == 0, f"target not attached: {put['FailedEntries']!r}"


    role_name = ctx.unique_name("sim2real-xsvc-hlexp-role-")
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
            {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {
                "Effect": "Allow",
                "Action": ["kms:DescribeKey", "kms:GenerateDataKey*"],
                "Resource": key_arn,
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="export-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="export-access"),
            "NoSuchEntity",
        )
    )
    # Runs before the role and datastore deletes: a running job still uses both.
    ctx.on_cleanup(
        lambda i=datastore_id: _wait_exports_terminal(healthlake, i, _cap(ctx, _JOB_TIMEOUT_S))
    )

    props = _wait_for(
        lambda: healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"],
        lambda p: p["DatastoreStatus"] in ("ACTIVE", "CREATE_FAILED"),
        _cap(ctx, _ACTIVE_TIMEOUT_S),
        "datastore ACTIVE",
    )
    assert props["DatastoreStatus"] == "ACTIVE", f"datastore ended {props['DatastoreStatus']!r}"

    endpoint = props["DatastoreEndpoint"].rstrip("/")
    status, stored = _fhir_post(
        ctx,
        f"{endpoint}/Patient",
        {"resourceType": "Patient", "name": [{"family": _FAMILY, "given": ["Lin"]}], "gender": "unknown"},
    )
    assert status == 201, f"FHIR create answered {status}: {stored!r}"
    patient_id = stored["id"]

    sent_uri = f"s3://{bucket}/export/"
    job_id = _start_export(
        healthlake,
        {
            "JobName": ctx.unique_name("sim2real-xsvc-hlexp-job-")[:64],
            "OutputDataConfig": {"S3Configuration": {"S3Uri": sent_uri, "KmsKeyId": key_arn}},
            "DataAccessRoleArn": role_arn,
            "DatastoreId": datastore_id,
        },
        _cap(ctx, _ROLE_WAIT_S),
    )
    assert _ID.fullmatch(job_id) and job_id != datastore_id, (
        f"JobId {job_id!r} is not a 32 hex character id of its own"
    )
    job = _wait_for(
        lambda: healthlake.describe_fhir_export_job(DatastoreId=datastore_id, JobId=job_id)[
            "ExportJobProperties"
        ],
        lambda p: p["JobStatus"] in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED"),
        _cap(ctx, _JOB_TIMEOUT_S),
        "export job terminal",
    )
    assert job["JobStatus"] == "COMPLETED", f"export job ended {job['JobStatus']!r}: {job.get('Message')!r}"
    described_uri = job["OutputDataConfig"]["S3Configuration"]["S3Uri"]

    received: list[dict] = []
    deadline = time.monotonic() + _cap(ctx, _DELIVERY_TIMEOUT_S)
    wanted = {"Export Job Completed"}
    while not {e["detail-type"] for e in received} >= wanted and time.monotonic() < deadline:
        received.extend(_drain(sqs, queue_url))

    kinds = {e["detail-type"] for e in received}
    assert wanted <= kinds, f"export job events at the rule's queue: {sorted(kinds)!r}"
    uris = set()
    for event in received:
        kind = event["detail-type"]
        assert event["source"] == "aws.healthlake", f"{kind}: source {event['source']!r}"
        assert event["resources"] == [datastore_arn], f"{kind}: resources {event['resources']!r}"
        detail = event["detail"]
        assert detail["jobId"] == job_id, f"{kind}: jobId is not the started job's"
        assert detail["datastoreId"] == datastore_id, f"{kind}: datastoreId {detail['datastoreId']!r}"
        uris.add(detail["outputDataConfig"]["s3Uri"])
    assert uris == {described_uri}, (
        f"events carry output URI(s) {sorted(uris)!r}; DescribeFHIRExportJob names {described_uri!r}"
    )

    where = urllib.parse.urlparse(described_uri)
    assert (where.scheme, where.netloc) == ("s3", bucket), f"output URI {described_uri!r}"
    prefix = where.path.lstrip("/")
    assert prefix.startswith("export/"), f"output URI {described_uri!r} is outside the sent {sent_uri!r}"
    exported = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".ndjson"):
                text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
                exported += [json.loads(line) for line in text.splitlines() if line.strip()]
    patients = {r["id"]: r for r in exported if r.get("resourceType") == "Patient"}
    assert set(patients) == {patient_id}, (
        f"export under the event's URI holds {len(patients)} Patient(s); expected only the stored one"
    )
    assert patients[patient_id]["name"][0]["family"] == _FAMILY, (
        f"exported family {patients[patient_id]['name'][0].get('family')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
