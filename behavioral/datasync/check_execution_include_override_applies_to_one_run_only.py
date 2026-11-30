"""execution-include-override-applies-to-one-run-only."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-include-override-applies-to-one-run-only"
GROUP = "data-transfer"
SERVICES = ["datasync"]

_OBJECTS = {
    "keep-alpha.csv": b"alpha,1\n",
    "keep-beta.csv": b"beta,2\n",
    "other.csv": b"gamma,3\n",
}
_TERMINAL = ("SUCCESS", "ERROR")
_RUN_WAIT_S = 600


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object in the bucket, page by page."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def _keys_under(s3, bucket: str, prefix: str) -> dict[str, bytes]:
    """The objects under ``prefix`` by relative name, leaving out the service's own marker folder."""
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            name = obj["Key"][len(prefix):]
            # DataSync may leave run markers under .aws-datasync/ in the destination.
            if name and not name.startswith(".aws-datasync/"):
                found[name] = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
    return found


def _settled(ds, exec_arn: str, budget_s: float, cap_s: float | None = None) -> dict:
    """Describe the execution until its status is terminal; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ds.describe_task_execution(TaskExecutionArn=exec_arn)
        if desc["Status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"execution still {desc['Status']!r} after {budget_s:.0f}s: the run budget "
                    "ended first; not graded"
                )
            raise AssertionError(f"execution still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _stop(ds, exec_arn: str) -> None:
    """Cleanup: cancel the execution unless it already ended, then wait for it to settle."""
    if ds.describe_task_execution(TaskExecutionArn=exec_arn)["Status"] not in _TERMINAL:
        try:
            ds.cancel_task_execution(TaskExecutionArn=exec_arn)
        except ClientError as exc:
            # It ended between the read and the cancel.
            if not exc.response["Error"]["Message"].startswith("Sync task cannot be cancelled"):
                raise
    _settled(ds, exec_arn, 45)


def _location(ds, bucket: str, subdir: str, role_arn: str) -> str:
    """Create an S3 location, retrying while the new role is not yet assumable by the service."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                Subdirectory=subdir,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Includes filter passed to StartTaskExecution narrows only that run: the task keeps no
    filter, and the next unfiltered run copies just the objects the first one left behind.

    Reference: https://docs.aws.amazon.com/datasync/latest/apireference/API_StartTaskExecution.html
    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/filtering.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")
    bucket = ctx.unique_name("sim2real-behav-dsf-")
    role = ctx.unique_name("sim2real-behav-dsf-role-")

    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for name, body in _OBJECTS.items():
        s3.put_object(Bucket=bucket, Key=f"landing/{name}", Body=body)

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}",
         "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}/*",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                    "s3:PutObjectTagging", "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="landing-to-archive",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="landing-to-archive"),
        "NoSuchEntity"))

    src = _location(ds, bucket, "/landing/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=src)))
    dst = _location(ds, bucket, "/archive/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=dst)))

    task_arn = ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst,
                              Name=ctx.unique_name("sim2real-behav-dsf-task-"),
                              Options={"LogLevel": "OFF", "VerifyMode": "ONLY_FILES_TRANSFERRED"},
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=task_arn)))

    rule = [{"FilterType": "SIMPLE_PATTERN", "Value": "/keep-*"}]
    narrowed = ds.start_task_execution(TaskArn=task_arn, Includes=rule)["TaskExecutionArn"]
    # A task cannot be deleted while its execution runs: stop it before that delete.
    ctx.on_cleanup(lambda arn=narrowed: _stop(ds, arn))
    first = _settled(ds, narrowed, _budget_s(ctx, _RUN_WAIT_S, 60), _RUN_WAIT_S)
    assert first["Status"] == "SUCCESS", f"filtered run ended {first['Status']!r}: {first.get('Result')!r}"
    assert first["Includes"] == rule, f"filtered run reported Includes {first['Includes']!r}"
    kept = {n: b for n, b in _OBJECTS.items() if n.startswith("keep-")}
    assert first["FilesTransferred"] == len(kept), (
        f"filtered run transferred {first['FilesTransferred']!r} files, expected {len(kept)}")
    landed = _keys_under(s3, bucket, "archive/")
    assert landed == kept, f"after the filtered run the destination holds {sorted(landed)!r}"

    stored = ds.describe_task(TaskArn=task_arn)
    assert stored["Includes"] == [], f"the task kept the run's filter: {stored['Includes']!r}"

    full = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=full: _stop(ds, arn))
    second = _settled(ds, full, _budget_s(ctx, _RUN_WAIT_S, 60), _RUN_WAIT_S)
    assert second["Status"] == "SUCCESS", f"unfiltered run ended {second['Status']!r}: {second.get('Result')!r}"
    assert second["Includes"] == [], f"unfiltered run reported Includes {second['Includes']!r}"
    left_behind = len(_OBJECTS) - len(kept)
    assert second["FilesTransferred"] == left_behind, (
        f"unfiltered run transferred {second['FilesTransferred']!r} files, expected {left_behind}")
    landed = _keys_under(s3, bucket, "archive/")
    assert landed == _OBJECTS, f"after both runs the destination holds {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
