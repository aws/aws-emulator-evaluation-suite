"""data-quality-job-runs-word-count-and-deletes."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-job-runs-word-count-and-deletes"
GROUP = "model-customization-jobs"
SERVICES = ["sagemaker"]

CATEGORY = "DataQualityEvaluation"
SCHEMA_VERSION = "3.0.0"
DATASET_DOC_VERSION = "5.0.0"
TERMINAL = ("Completed", "Failed", "Stopped")
JOB_STATUSES = ("InProgress", "Completed", "Failed", "Stopping", "Stopped", "Deleting", "DeleteFailed")
ROWS = [
    "the quick brown fox",
    "jumps over the lazy dog",
    "seven words make up this short sentence",
    "two words",
    "one",
]
TAG = [{"Key": "sim2real", "Value": "data-quality-job"}]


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


def _error(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(30.0, left - 60.0)


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})


def _delete_bucket(s3, bucket: str) -> None:
    _empty_bucket(s3, bucket)
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _s3_text(s3, uri: str) -> str:
    parts = urlparse(uri)
    return s3.get_object(Bucket=parts.netloc, Key=parts.path.lstrip("/"))["Body"].read().decode()


def _describe(sm, name: str):
    try:
        return sm.describe_job(JobName=name, JobCategory=CATEGORY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _job_gone(sm, name: str, budget_s: float) -> None:
    _poll(lambda: _describe(sm, name), lambda d: d is None, budget_s, f"job {name} gone")


def _retire_job(sm, name: str, budget_s: float) -> None:
    """Stop the job if it still runs, wait for a terminal status, delete it and wait until gone."""
    desc = _describe(sm, name)
    if desc is None:
        return
    if desc["JobStatus"] in ("InProgress", "Stopping"):
        if desc["JobStatus"] == "InProgress":
            sm.stop_job(JobName=name, JobCategory=CATEGORY)
        _poll(lambda: _describe(sm, name), lambda d: d is None or d["JobStatus"] in TERMINAL,
              budget_s, f"job {name} terminal")
    if _describe(sm, name) is not None:
        try:
            sm.delete_job(JobName=name, JobCategory=CATEGORY)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
    _job_gone(sm, name, budget_s)


def _job_names(sm, name: str) -> dict:
    found = {}
    for page in sm.get_paginator("list_jobs").paginate(JobCategory=CATEGORY, NameContains=name):
        for s in page["JobSummaries"]:
            found[s["JobName"]] = s
    return found


def _role_policy(bucket: str, hub_arn: str, region: str, account: str) -> str:
    content_arn = hub_arn.replace(":hub/", ":hub-content/", 1) + "/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["sagemaker:ImportHubContent", "sagemaker:UpdateHubContent",
                        "sagemaker:DescribeHubContent", "sagemaker:DescribeHub"],
             "Resource": [hub_arn, content_arn]},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{region}:{account}:log-group:/aws/sagemaker/Job/*"},
        ],
    })


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A data quality evaluation job created on a registered dataset is described and listed,
    runs to Completed, writes its report under its own folder and records itself on the dataset;
    once deleted, DescribeJob answers ResourceNotFound and ListJobs no longer returns it.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account
    job_wait_s = 1500.0
    arn_part = r"arn:aws[a-z-]*"

    bucket = ctx.unique_name("sim2real-dq-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))
    body = "\n".join(json.dumps({"text": r}) for r in ROWS) + "\n"
    s3.put_object(Bucket=bucket, Key="data/rows.jsonl", Body=body.encode())

    hub = ctx.unique_name("sim2real-dq-hub-")
    hub_arn = sm.create_hub(HubName=hub, HubDescription="data quality evaluation input",
                            Tags=TAG)["HubArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    _poll(lambda: sm.describe_hub(HubName=hub)["HubStatus"], lambda s: s == "InService",
          _left(ctx, 300.0), f"hub {hub} InService")

    role = ctx.unique_name("sim2real-dq-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="dataset-access",
                        PolicyDocument=_role_policy(bucket, hub_arn, region, account))

    dataset = ctx.unique_name("sim2real-dq-set-")
    document = {"DatasetFileFormat": "Custom", "DatasetType": "BYOD",
                "DatasetS3Bucket": bucket, "DatasetS3Prefix": "data"}
    imported = sm.import_hub_content(
        HubName=hub, HubContentName=dataset, HubContentType="DataSet",
        HubContentVersion="1.0.0", DocumentSchemaVersion=DATASET_DOC_VERSION,
        HubContentDocument=json.dumps(document), Tags=TAG)
    dataset_arn = imported["HubContentArn"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="DataSet",
                                      HubContentName=dataset, HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    want_set = (rf"^{arn_part}:sagemaker:{re.escape(region)}:{account}:hub-content/"
                rf"{re.escape(hub)}/DataSet/{re.escape(dataset)}/1\.0\.0$")
    assert re.match(want_set, dataset_arn), f"ImportHubContent returned {dataset_arn!r}, expected {want_set!r}"

    # IAM exposes no condition that says a new role is assumable by a service.
    time.sleep(10)  # fixed-wait: IAM propagation before the service assumes the role

    name = ctx.unique_name("sim2real-dq-job-")
    operations = [{"Operator": "word_count", "Config": {"View": [{"Role": "Text", "Column": "text"}]}}]
    config = {
        "InputDataConfig": [{"DatasetArn": dataset_arn}],
        "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/out/"},
        "EvaluationConfig": {"Operations": operations},
    }
    created = sm.create_job(JobName=name, RoleArn=role_arn, JobCategory=CATEGORY,
                            JobConfigSchemaVersion=SCHEMA_VERSION,
                            JobConfigDocument=json.dumps(config), Tags=TAG)
    ctx.on_cleanup(lambda: _retire_job(sm, name, _left(ctx, 600.0)))
    job_arn = created["JobArn"]
    want_arn = rf"^{arn_part}:sagemaker:{re.escape(region)}:{account}:job/{CATEGORY}/{re.escape(name)}$"
    assert re.match(want_arn, job_arn), f"CreateJob returned JobArn {job_arn!r}, expected {want_arn!r}"

    # DescribeJob can answer ResourceNotFound for a few seconds after CreateJob.
    desc = _poll(lambda: _describe(sm, name), lambda d: d is not None, 60.0, f"job {name} readable")
    assert desc["JobName"] == name, f"DescribeJob JobName {desc['JobName']!r}, expected {name!r}"
    assert desc["JobArn"] == job_arn, f"DescribeJob JobArn {desc['JobArn']!r} differs from CreateJob's"
    assert desc["RoleArn"] == role_arn, f"DescribeJob RoleArn {desc['RoleArn']!r}, expected the passed role"
    assert desc["JobCategory"] == CATEGORY, f"DescribeJob JobCategory {desc['JobCategory']!r}"
    assert desc["JobConfigSchemaVersion"] == SCHEMA_VERSION, (
        f"DescribeJob JobConfigSchemaVersion {desc['JobConfigSchemaVersion']!r}, expected {SCHEMA_VERSION!r}")
    assert desc["JobStatus"] in JOB_STATUSES, f"DescribeJob JobStatus {desc['JobStatus']!r} not in the model enum"
    echoed = json.loads(desc["JobConfigDocument"])
    assert echoed["InputDataConfig"] == config["InputDataConfig"], (
        f"DescribeJob InputDataConfig {echoed.get('InputDataConfig')!r}, expected {config['InputDataConfig']!r}")
    assert echoed["EvaluationConfig"] == config["EvaluationConfig"], (
        f"DescribeJob EvaluationConfig {echoed.get('EvaluationConfig')!r}, expected {config['EvaluationConfig']!r}")

    listed = _poll(lambda: _job_names(sm, name), lambda f: name in f, 60.0, f"job {name} listed")
    summary = listed[name]
    assert summary["JobArn"] == job_arn, f"ListJobs JobArn {summary['JobArn']!r} differs from CreateJob's"
    assert summary["JobCategory"] == CATEGORY, f"ListJobs JobCategory {summary['JobCategory']!r}"

    final = _poll(lambda: _describe(sm, name), lambda d: d["JobStatus"] in TERMINAL,
                  min(job_wait_s, _left(ctx, job_wait_s)), f"job {name} terminal")
    assert final["JobStatus"] == "Completed", (
        f"job ended {final['JobStatus']!r} ({final.get('SecondaryStatus')!r}), expected 'Completed'")
    assert "EndTime" in final, f"a completed job carries EndTime; members were {sorted(final)!r}"

    meta_uri = json.loads(final["JobConfigDocument"]).get("MetadataS3Uri")
    assert meta_uri, "the completed job's JobConfigDocument carries no MetadataS3Uri"
    parsed = urlparse(meta_uri)
    assert parsed.scheme == "s3" and parsed.netloc == bucket, (
        f"MetadataS3Uri {meta_uri!r} is not in the output bucket")
    key = parsed.path.lstrip("/")
    assert key.startswith(f"out/data-quality-evaluation/{name}/"), (
        f"MetadataS3Uri key {key!r} is not under the job's own folder")
    meta = json.loads(_s3_text(s3, meta_uri))
    assert meta["JobArn"] == job_arn, "metadata.json names a different job"
    counts = {r: len(r.split()) for r in ROWS}
    (record_uri,) = meta["Reports"]["RecordLevel"]
    scored = {}
    for line in _s3_text(s3, record_uri).splitlines():
        if line.strip():
            row = json.loads(line)
            scored[row["text"]] = row["dq_word_count__text"]
    assert scored == counts, f"record-level word counts {scored!r}, expected {counts!r}"
    (aggregate_uri,) = meta["Reports"]["Aggregate"]
    report = json.loads(_s3_text(s3, aggregate_uri))
    assert report["total_samples"] == len(ROWS), (
        f"aggregate total_samples {report['total_samples']!r}, expected {len(ROWS)}")
    (summary_wc,) = report["word_count"]
    stats = summary_wc["result"]
    values = list(counts.values())
    assert (stats["min"], stats["max"]) == (min(values), max(values)), (
        f"aggregate word_count min/max {stats!r}, expected {min(values)}/{max(values)}")
    assert abs(stats["mean"] - sum(values) / len(values)) < 1e-9, (
        f"aggregate word_count mean {stats['mean']!r}, expected {sum(values) / len(values)!r}")

    content = sm.describe_hub_content(HubName=hub, HubContentType="DataSet", HubContentName=dataset)
    recorded = json.loads(content["HubContentDocument"])["JobMetadata"]
    mine = [e for e in recorded if e.get("JobName") == name]
    assert len(mine) == 1 and mine[0].get("JobType") == CATEGORY, (
        f"the dataset's JobMetadata holds {recorded!r}, expected one {CATEGORY} entry for the job")

    sm.delete_job(JobName=name, JobCategory=CATEGORY)
    _job_gone(sm, name, _left(ctx, 600.0))
    code, message = _error(lambda: sm.describe_job(JobName=name, JobCategory=CATEGORY))
    got = (code, message.replace(name, "<job-name>"))
    want = ("ResourceNotFound", "Job '<job-name>' not found for jobType DATASET_QUALITY_EVALUATION")
    assert got == want, f"DescribeJob on the deleted job answered {got!r}, expected {want!r}"
    remaining = _poll(lambda: _job_names(sm, name), lambda f: name not in f, 60.0,
                      f"job {name} absent from ListJobs")
    assert name not in remaining, f"ListJobs still returns the deleted job: {sorted(remaining)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
