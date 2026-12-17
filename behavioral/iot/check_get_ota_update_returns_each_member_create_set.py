"""get-ota-update-returns-each-member-create-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-ota-update-returns-each-member-create-set"
GROUP = "relation"
SERVICES = ["iot"]

_FIRMWARE = b"sim2real firmware image for an over-the-air update\n"


def _ignore_missing(undo, *codes: str):
    """A cleanup running ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _ota_state(iot, ota_id: str) -> str:
    try:
        return iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"]["otaUpdateStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _retire_ota_update(iot, ota_id: str) -> None:
    """Cancel the update's job, delete the update with its job, and wait until it is gone."""
    try:
        job_id = iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"].get("awsIotJobId")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if job_id:
        try:
            iot.cancel_job(jobId=job_id, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException",
                                                      "InvalidRequestException"):
                raise
        _until(lambda: iot.describe_job(jobId=job_id)["job"]["status"],
               lambda s: s in ("CANCELED", "COMPLETED", "DELETION_IN_PROGRESS"),
               "job cancellation", 120)
    iot.delete_ota_update(otaUpdateId=ota_id, deleteStream=False, forceDeleteAWSJob=True)
    final = _until(lambda: _ota_state(iot, ota_id),
                   lambda s: s in ("GONE", "DELETE_FAILED"), "OTA update deletion", 420, 5.0)
    if final != "GONE":
        raise AssertionError(f"OTA update {ota_id} ended in {final}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetOTAUpdate returns each member CreateOTAUpdate set with the value it was given, and the
    AWS IoT job the update created carries the same targets, rollout and presigned-URL settings.
    """
    iot, iam, s3 = ctx.client("iot"), ctx.client("iam"), ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ota-fw-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignore_missing(lambda b=bucket: _empty_and_delete_bucket(s3, b),
                                   "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "ota-members"}]})
    s3.put_object(Bucket=bucket, Key="image.bin", Body=_FIRMWARE)

    role = ctx.unique_name("sim2real-ota-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "ota-members"}])["Role"]["Arn"]
    policy_name = "ota-update-service"
    ctx.on_cleanup(_ignore_missing(lambda r=role: _delete_role(iam, r, policy_name),
                                   "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            # AWS IoT tags, reads and, on a forced delete, deletes the update's job as this role.
            {"Effect": "Allow",
             "Action": ["iot:CreateJob", "iot:TagResource", "iot:DescribeJob", "iot:DeleteJob"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["iam:GetRole", "iam:PassRole"], "Resource": role_arn},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ]}))

    thing = ctx.unique_name("sim2real-ota-dev-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_ignore_missing(lambda t=thing: iot.delete_thing(thingName=t),
                                   "ResourceNotFoundException"))

    # fixed-wait: IAM exposes no signal that a new role is assumable by AWS IoT yet.
    time.sleep(15)

    ota_id = ctx.unique_name("sim2real-ota-")
    sent = {
        "description": "staged firmware rollout to one device",
        "targets": [thing_arn],
        "protocols": ["HTTP"],
        "targetSelection": "SNAPSHOT",
        "awsJobExecutionsRolloutConfig": {"maximumPerMinute": 7},
        "awsJobPresignedUrlConfig": {"expiresInSec": 900},
        "additionalParameters": {"channel": "beta", "build": "1042"},
    }
    files = [{"fileName": "image.bin", "fileVersion": "1",
              "fileLocation": {"s3Location": {"bucket": bucket, "key": "image.bin"}}}]
    made = iot.create_ota_update(otaUpdateId=ota_id, files=files, roleArn=role_arn,
                                 tags=[{"Key": "sim2real", "Value": "ota-members"}], **sent)
    ctx.on_cleanup(lambda o=ota_id: _retire_ota_update(iot, o))
    assert made["otaUpdateId"] == ota_id, f"create returned otaUpdateId {made['otaUpdateId']!r}"

    info = _until(lambda: iot.get_ota_update(otaUpdateId=ota_id)["otaUpdateInfo"],
                  lambda i: i["otaUpdateStatus"] in ("CREATE_COMPLETE", "CREATE_FAILED"),
                  "a terminal create status", 180)
    assert info["otaUpdateStatus"] == "CREATE_COMPLETE", (
        f"OTA update ended {info['otaUpdateStatus']!r}: {info.get('errorInfo')!r}"
    )
    assert info["otaUpdateId"] == ota_id, f"GetOTAUpdate otaUpdateId is {info['otaUpdateId']!r}"
    for member, value in sent.items():
        assert info.get(member) == value, (
            f"GetOTAUpdate {member} is {info.get(member)!r}, CreateOTAUpdate set {value!r}"
        )
    got_files = [(f["fileName"], f.get("fileVersion"), f["fileLocation"]["s3Location"]["key"])
                 for f in info["otaUpdateFiles"]]
    assert got_files == [("image.bin", "1", "image.bin")], f"otaUpdateFiles are {got_files!r}"

    job = iot.describe_job(jobId=info["awsIotJobId"])["job"]
    assert job["targets"] == [thing_arn], f"the update's job targets {job['targets']!r}"
    assert job["targetSelection"] == "SNAPSHOT", f"job targetSelection is {job['targetSelection']!r}"
    assert job.get("jobExecutionsRolloutConfig", {}).get("maximumPerMinute") == 7, (
        f"job rollout config is {job.get('jobExecutionsRolloutConfig')!r}"
    )
    assert job.get("presignedUrlConfig", {}).get("expiresInSec") == 900, (
        f"job presigned URL config is {job.get('presignedUrlConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
