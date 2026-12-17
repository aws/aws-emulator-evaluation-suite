"""batch-update-encryption-rekeys-listed-objects-and-rejects-an-alias-key-arn."""
from __future__ import annotations

import csv
import io
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-encryption-rekeys-listed-objects-and-rejects-an-alias-key-arn"
GROUP = "batch-operations"
SERVICES = ["kms", "s3", "s3control"]

_LISTED = ("rekey/alpha.txt", "rekey/beta.txt")
_UNLISTED = "rekey/gamma.txt"
_KEY_ARN = r"arn:[a-z-]+:kms:{region}:{account}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = ("Complete", "Failed", "Cancelled")
_OPEN = ("New", "Preparing", "Suspended", "Ready", "Active", "Pausing", "Paused")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An S3UpdateObjectEncryption job moves exactly the manifest's SSE-KMS objects to a second key
    and leaves the rest on the first; CreateJob refuses an alias ARN as the key, while it accepts a
    key ARN in another Region and holds that job for confirmation, which cancelling ends unrun.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/batch-ops-update-encryption.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()
    account = caller["Account"]
    partition = caller["Arn"].split(":")[1]
    key_shape = re.compile(_KEY_ARN.format(region=re.escape(ctx.region), account=account))

    key_a = _own_key(ctx, kms, "current", key_shape)
    key_b = _own_key(ctx, kms, "target", key_shape)

    bucket = ctx.unique_name("sim2real-xsvc-rekey-")
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))

    bodies = {}
    for key in (*_LISTED, _UNLISTED):
        bodies[key] = f"payload of {key}".encode()
        s3.put_object(Bucket=bucket, Key=key, Body=bodies[key],
                      ServerSideEncryption="aws:kms", SSEKMSKeyId=key_a)
    for key in (*_LISTED, _UNLISTED):
        _assert_key(s3, bucket, key, key_a, "before any job ran")

    manifest_key = "manifests/rekey.csv"
    manifest_etag = s3.put_object(
        Bucket=bucket, Key=manifest_key,
        Body="".join(f"{bucket},{k}\n" for k in _LISTED).encode(),
    )["ETag"].strip('"')
    role_arn = _batch_role(ctx, iam, partition, bucket, (key_a, key_b))

    def job_request(kms_arn: str, confirm: bool, label: str) -> dict:
        return {
            "AccountId": account,
            "ConfirmationRequired": confirm,
            "Operation": {"S3UpdateObjectEncryption": {
                "ObjectEncryption": {"SSEKMS": {"KMSKeyArn": kms_arn}}
            }},
            "Report": {
                "Bucket": f"arn:{partition}:s3:::{bucket}",
                "Format": "Report_CSV_20180820",
                "Enabled": True,
                "Prefix": "reports",
                "ReportScope": "AllTasks",
            },
            "Manifest": {
                "Spec": {"Format": "S3BatchOperations_CSV_20180820", "Fields": ["Bucket", "Key"]},
                "Location": {"ObjectArn": f"arn:{partition}:s3:::{bucket}/{manifest_key}",
                             "ETag": manifest_etag},
            },
            "Priority": 10,
            "RoleArn": role_arn,
            "ClientRequestToken": str(uuid.uuid4()),
            "Description": f"{bucket}-{label}",
            "Tags": [{"Key": "sim2real", "Value": "rekey"}],
        }

    job = _run_job(ctx, s3c, account, lambda: job_request(key_b, False, "rekey"))
    assert job["Status"] == "Complete", (
        f"the re-encryption job ended {job['Status']!r} with reasons "
        f"{job.get('FailureReasons')!r}, expected Complete"
    )
    summary = job["ProgressSummary"]
    counts = (summary["TotalNumberOfTasks"], summary["NumberOfTasksSucceeded"],
              summary["NumberOfTasksFailed"])
    assert counts == (2, 2, 0), (
        f"ProgressSummary (total, succeeded, failed) was {counts!r}, expected (2, 2, 0)"
    )

    for key in _LISTED:
        _assert_key(s3, bucket, key, key_b, "after the job listed it")
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == bodies[key], f"{key} read back {body!r} after re-encryption"
    _assert_key(s3, bucket, _UNLISTED, key_a, "after a job that did not list it")

    outcomes = _report_outcomes(s3, bucket, job["JobId"])
    assert outcomes == {k: "succeeded" for k in _LISTED}, (
        f"the completion report recorded {outcomes!r}, expected both listed keys succeeded"
    )

    alias_arn = f"arn:{partition}:kms:{ctx.region}:{account}:alias/aws/s3"
    got = _refusal(ctx, s3c, account, job_request(alias_arn, True, "alias"))
    assert got == ("InvalidRequest", "Request invalid"), f"an alias ARN as the target key gave {got!r}"

    # Any Region other than the run's own; no resource is created there.
    foreign = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    foreign_arn = f"arn:{partition}:kms:{foreign}:{account}:key/{uuid.uuid4()}"
    held_id = s3c.create_job(**job_request(foreign_arn, True, "foreign"))["JobId"]
    ctx.on_cleanup(lambda jid=held_id: _settle_job(ctx, s3c, account, jid))
    assert _JOB_ID.fullmatch(held_id), f"CreateJob returned a JobId shaped {held_id!r}"
    held = _poll_job(ctx, s3c, account, held_id, ("Suspended", *_TERMINAL))
    assert (held["Status"], held.get("FailureReasons", [])) == ("Suspended", []), (
        f"a job naming a key ARN in {foreign} settled {held['Status']!r} with reasons "
        f"{held.get('FailureReasons')!r}, expected Suspended awaiting confirmation"
    )
    echoed = held["Operation"]["S3UpdateObjectEncryption"]["ObjectEncryption"]["SSEKMS"]
    assert echoed["KMSKeyArn"] == foreign_arn, "DescribeJob did not echo the requested key ARN"
    s3c.update_job_status(AccountId=account, JobId=held_id, RequestedJobStatus="Cancelled",
                          StatusUpdateReason="not confirmed")
    held = _poll_job(ctx, s3c, account, held_id, _TERMINAL)
    assert held["Status"] == "Cancelled", f"the cancelled job settled {held['Status']!r}"
    ran = held.get("ProgressSummary", {})
    ran = (ran.get("NumberOfTasksSucceeded"), ran.get("NumberOfTasksFailed"))
    assert ran == (0, 0), (
        f"the job cancelled before confirmation reported (succeeded, failed) tasks {ran!r}, "
        "expected (0, 0)"
    )

    seen = _poll_listed(ctx, s3c, account, bucket, f"{bucket}-foreign")
    assert f"{bucket}-alias" not in seen, (
        f"ListJobs shows a job from the refused alias request among {sorted(seen)!r}"
    )
    for key in _LISTED:
        _assert_key(s3, bucket, key, key_b, "after the refused and the cancelled requests")
    _assert_key(s3, bucket, _UNLISTED, key_a, "after the refused and the cancelled requests")

def _deadline(ctx, seconds: float) -> float:
    """A monotonic deadline ``seconds`` away, never past the time the runner leaves the check."""
    left = ctx.time_left()
    if left is not None:
        seconds = max(5.0, min(seconds, left - 10.0))
    return time.monotonic() + seconds


def _own_key(ctx, kms, purpose: str, shape) -> str:
    """A symmetric customer managed key, scheduled for deletion after everything else is gone."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc rekey {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": "rekey"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _schedule_key_deletion(kms, kid))
    assert shape.fullmatch(meta["Arn"]), f"CreateKey returned an ARN shaped {meta['Arn']!r}"
    return meta["Arn"]


def _schedule_key_deletion(kms, key_id: str) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _create_bucket(ctx, s3, name: str) -> None:
    params: dict = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _delete_bucket(s3, name: str) -> None:
    """Empty and delete the bucket, then read it until it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=name, WaiterConfig={"Delay": 2, "MaxAttempts": 15}
    )


def _assert_key(s3, bucket: str, key: str, want: str, when: str) -> None:
    head = s3.head_object(Bucket=bucket, Key=key)
    got = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    assert got == ("aws:kms", want), (
        f"{key} {when} reported encryption {got[0]!r} with "
        f"{'the expected key' if got[1] == want else 'another key: ' + repr(got[1])}"
    )


def _batch_role(ctx, iam, partition: str, bucket: str, keys: tuple) -> str:
    """A role the batch service assumes, allowed the bucket's objects and both keys only."""
    name = ctx.unique_name("sim2real-xsvc-rekey-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "batchoperations.s3.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "rekey"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:UpdateObjectEncryption",
                    "s3:PutObject", "s3:GetBucketLocation"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:ReEncrypt*"],
         "Resource": list(keys)},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="rekey", PolicyDocument=json.dumps(policy))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _run_job(ctx, s3c, account: str, request) -> dict:
    """Create the job and poll it to a terminal status, retrying only an unassumable new role."""
    # fixed-wait: IAM exposes no signal that a new role is assumable; the retry below bounds it
    time.sleep(10)
    job = {}
    for _ in range(4):
        job_id = s3c.create_job(**request())["JobId"]
        assert _JOB_ID.fullmatch(job_id), f"CreateJob returned a JobId shaped {job_id!r}"
        ctx.on_cleanup(lambda jid=job_id: _settle_job(ctx, s3c, account, jid))
        job = _poll_job(ctx, s3c, account, job_id, _TERMINAL)
        reasons = " ".join(r.get("FailureReason", "") for r in job.get("FailureReasons", []))
        if not (job["Status"] == "Failed" and "assume" in reasons):
            return job
        time.sleep(2)
    return job

def _poll_job(ctx, s3c, account: str, job_id: str, until: tuple) -> dict:
    deadline = _deadline(ctx, 600)
    while True:
        job = s3c.describe_job(AccountId=account, JobId=job_id)["Job"]
        if job["Status"] in until:
            return job
        if time.monotonic() >= deadline:
            raise AssertionError(f"the job was still {job['Status']!r}, not one of {until!r}")
        time.sleep(2)


def _settle_job(ctx, s3c, account: str, job_id: str) -> None:
    """Cancel the job if it is still open and wait until it reads terminal."""
    status = s3c.describe_job(AccountId=account, JobId=job_id)["Job"]["Status"]
    if status in _OPEN:
        s3c.update_job_status(AccountId=account, JobId=job_id, RequestedJobStatus="Cancelled",
                              StatusUpdateReason="teardown")
    _poll_job(ctx, s3c, account, job_id, _TERMINAL)


def _refusal(ctx, s3c, account: str, request: dict) -> tuple:
    """The (code, message) CreateJob refuses ``request`` with; an accepted job fails the check."""
    try:
        job_id = s3c.create_job(**request)["JobId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda jid=job_id: _settle_job(ctx, s3c, account, jid))
    job = _poll_job(ctx, s3c, account, job_id, ("Suspended", *_TERMINAL))
    raise AssertionError(
        f"CreateJob accepted the request; the job reached {job['Status']!r} "
        f"with reasons {job.get('FailureReasons')!r}"
    )


def _report_outcomes(s3, bucket: str, job_id: str) -> dict:
    """Key to task status from the completion report's result files."""
    outcomes = {}
    prefix = f"reports/job-{job_id}/results/"
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
            for row in csv.reader(io.StringIO(text)):
                outcomes[row[1]] = row[3]
    return outcomes


def _poll_listed(ctx, s3c, account: str, bucket: str, want: str) -> set:
    """This check's job descriptions in ListJobs, polled until ``want`` is among them."""
    deadline = _deadline(ctx, 120)
    while True:
        names, token = set(), None
        for _ in range(20):
            page = s3c.list_jobs(AccountId=account, **({"NextToken": token} if token else {}))
            names |= {j.get("Description", "") for j in page.get("Jobs", [])
                      if j.get("Description", "").startswith(bucket)}
            token = page.get("NextToken")
            if not token:
                break
        if want in names:
            return names
        if time.monotonic() >= deadline:
            raise AssertionError(f"ListJobs never showed {want!r}; it showed {sorted(names)!r}")
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
