"""create-job-duplicate-name-rejected-until-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-duplicate-name-rejected-until-deleted"
GROUP = "model-customization-jobs"
SERVICES = ["sagemaker"]

CATEGORY = "DataQualityEvaluation"
SCHEMA_VERSION = "3.0.0"
TERMINAL = ("Completed", "Failed", "Stopped")
LABEL = [{"Key": "sim2real", "Value": "duplicate-job-name"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) of the refusal; an accepted call raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {result!r}")


def _remaining(ctx, fallback: float) -> float:
    left = ctx.time_left()
    return fallback if left is None else max(30.0, left - 60.0)


def _until(read, ok, limit_s: float, label: str):
    """Poll ``read`` until ``ok``; raise with the last answer once ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    pause = 1.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(pause)
        pause = min(2.0, pause + 0.5)


def _read_job(sm, name: str):
    try:
        return sm.describe_job(JobName=name, JobCategory=CATEGORY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _stop_and_delete(sm, name: str, limit_s: float) -> None:
    """Stop a running job, wait for its terminal status, delete it and wait until it is gone."""
    job = _read_job(sm, name)
    if job is None:
        return
    if job["JobStatus"] == "InProgress":
        sm.stop_job(JobName=name, JobCategory=CATEGORY)
    _until(lambda: _read_job(sm, name), lambda j: j is None or j["JobStatus"] in TERMINAL,
           limit_s, f"job {name} terminal")
    try:
        sm.delete_job(JobName=name, JobCategory=CATEGORY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    _until(lambda: _read_job(sm, name), lambda j: j is None, limit_s, f"job {name} deleted")


def _listed(sm, name: str) -> list:
    pages = sm.get_paginator("list_jobs").paginate(JobCategory=CATEGORY, NameContains=name)
    return [s for page in pages for s in page["JobSummaries"] if s["JobName"] == name]


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _job_document(dataset_arn: str, bucket: str, operator: str) -> str:
    return json.dumps({
        "InputDataConfig": [{"DatasetArn": dataset_arn}],
        "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/results/"},
        "EvaluationConfig": {"Operations": [
            {"Operator": operator, "Config": {"View": [{"Role": "Text", "Column": "line"}]}}]},
    })


def _operator(job: dict) -> str:
    return json.loads(job["JobConfigDocument"])["EvaluationConfig"]["Operations"][0]["Operator"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateJob refuses a name an existing job of the category holds, leaving that job as it was;
    once that job has ended and is deleted, the identical request succeeds.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    stop_wait_s = 900.0

    bucket = ctx.unique_name("sim2real-dupjob-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    lines = ["alpha beta", "gamma delta epsilon", "zeta"]
    s3.put_object(Bucket=bucket, Key="input/lines.jsonl",
                  Body="".join(json.dumps({"line": x}) + "\n" for x in lines).encode())

    hub = ctx.unique_name("sim2real-dupjob-hub-")
    hub_arn = sm.create_hub(HubName=hub, HubDescription="job name reuse", Tags=LABEL)["HubArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    _until(lambda: sm.describe_hub(HubName=hub)["HubStatus"], lambda s: s == "InService",
           _remaining(ctx, 300.0), f"hub {hub}")

    role = ctx.unique_name("sim2real-dupjob-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    contents = hub_arn.replace(":hub/", ":hub-content/", 1) + "/*"
    iam.put_role_policy(RoleName=role, PolicyName="evaluation-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["sagemaker:DescribeHub", "sagemaker:DescribeHubContent",
                        "sagemaker:ImportHubContent", "sagemaker:UpdateHubContent"],
             "Resource": [hub_arn, contents]},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/Job/*"},
        ],
    }))

    dataset = ctx.unique_name("sim2real-dupjob-set-")
    registered = sm.import_hub_content(
        HubName=hub, HubContentName=dataset, HubContentType="DataSet", HubContentVersion="1.0.0",
        DocumentSchemaVersion="5.0.0", Tags=LABEL,
        HubContentDocument=json.dumps({"DatasetFileFormat": "Custom", "DatasetType": "BYOD",
                                       "DatasetS3Bucket": bucket, "DatasetS3Prefix": "input"}))
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="DataSet",
                                      HubContentName=dataset, HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    dataset_arn = registered["HubContentArn"]
    set_shape = (rf"^arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:hub-content/"
                 rf"{re.escape(hub)}/DataSet/{re.escape(dataset)}/1\.0\.0$")
    assert re.match(set_shape, dataset_arn), f"ImportHubContent returned {dataset_arn!r}, expected {set_shape!r}"

    # IAM exposes no condition that says a new role is assumable by a service.
    time.sleep(10)  # fixed-wait: IAM propagation before the service assumes the role

    name = ctx.unique_name("sim2real-dupjob-")
    first = _job_document(dataset_arn, bucket, "word_count")
    second = _job_document(dataset_arn, bucket, "character_count")
    request = {"JobName": name, "RoleArn": role_arn, "JobCategory": CATEGORY,
               "JobConfigSchemaVersion": SCHEMA_VERSION, "Tags": LABEL}

    first_arn = sm.create_job(JobConfigDocument=first, **request)["JobArn"]
    ctx.on_cleanup(lambda: _stop_and_delete(sm, name, _remaining(ctx, stop_wait_s)))
    job_shape = (rf"^arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:job/"
                 rf"{CATEGORY}/{re.escape(name)}$")
    assert re.match(job_shape, first_arn), f"CreateJob returned {first_arn!r}, expected {job_shape!r}"
    held = _until(lambda: _read_job(sm, name), lambda j: j is not None, 60.0, f"job {name} readable")
    assert _operator(held) == "word_count", f"the first job runs {_operator(held)!r}, expected 'word_count'"

    code, message = _refusal(lambda: sm.create_job(JobConfigDocument=second, **request))
    got = (code, message.replace(name, "<job-name>"))
    want = ("ResourceInUse", "Job '<job-name>' already exists")
    assert got == want, f"a second CreateJob with the same name answered {got!r}, expected {want!r}"

    after = _read_job(sm, name)
    assert after is not None and _operator(after) == "word_count", (
        f"after the refusal the job runs {after and _operator(after)!r}, expected 'word_count'")
    assert after["JobArn"] == held["JobArn"], "the refused CreateJob replaced the existing job"
    same = _listed(sm, name)
    assert len(same) == 1, f"ListJobs returns {len(same)} jobs named {name!r}, expected 1"

    if after["JobStatus"] == "InProgress":
        try:
            sm.stop_job(JobName=name, JobCategory=CATEGORY)
        except ClientError:
            # A short job may finish between the read and the stop; anything else is a failure.
            if (_read_job(sm, name) or {}).get("JobStatus") != "Completed":
                raise
    ended = _until(lambda: _read_job(sm, name),
                   lambda j: j is not None and j["JobStatus"] in TERMINAL,
                   min(stop_wait_s, _remaining(ctx, stop_wait_s)), f"job {name} ended")
    assert ended["JobStatus"] in ("Stopped", "Completed"), (
        f"the job ended {ended['JobStatus']!r}, expected 'Stopped' or 'Completed'")
    sm.delete_job(JobName=name, JobCategory=CATEGORY)
    _until(lambda: _read_job(sm, name), lambda j: j is None, _remaining(ctx, 600.0),
           f"job {name} deleted")

    sm.create_job(JobConfigDocument=second, **request)
    reused = _until(lambda: _read_job(sm, name), lambda j: j is not None, 60.0,
                    f"job {name} readable again")
    assert _operator(reused) == "character_count", (
        f"the job created after the delete runs {_operator(reused)!r}, expected 'character_count'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
