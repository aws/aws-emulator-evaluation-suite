"""list-job-runs-failed-filter-reports-raising-spark-script."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-failed-filter-reports-raising-spark-script"
GROUP = "state"
SERVICES = ["emr-serverless"]

_SQUARES_N = 2000
_JOB_DEADLINE_S = 900.0
_TERMINAL = {"SUCCESS", "FAILED", "CANCELLED"}

_GOOD_SCRIPT = """
import sys
from pyspark.sql import SparkSession

spark = SparkSession.builder.appName("squares").getOrCreate()
n, dest = int(sys.argv[1]), sys.argv[2]
total = spark.sparkContext.parallelize(range(n), 2).map(lambda x: x * x).sum()
spark.createDataFrame([(str(total),)], ["v"]).coalesce(1).write.mode("overwrite").text(dest)
spark.stop()
"""

_RAISED = "the job script stops here on purpose"
_RAISING_SCRIPT = f"""
import sys
from pyspark.sql import SparkSession

spark = SparkSession.builder.appName("raises").getOrCreate()
spark.sparkContext.parallelize(range(int(sys.argv[1])), 2).count()
raise RuntimeError("{_RAISED}")
"""

_SMALL_SPARK = (
    "--conf spark.driver.cores=1 --conf spark.driver.memory=2g "
    "--conf spark.executor.cores=1 --conf spark.executor.memory=2g "
    "--conf spark.executor.instances=1 --conf spark.dynamicAllocation.enabled=false"
)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Spark job whose own script raises ends FAILED and is listed under states=[FAILED] only,
    while its twin that succeeds is listed under SUCCESS and leaves the computed result in S3.
    """
    emrs = ctx.client("emr-serverless")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    role_arn = _make_job_role(ctx, bucket)
    s3.put_object(Bucket=bucket, Key="code/good.py", Body=_GOOD_SCRIPT.encode())
    s3.put_object(Bucket=bucket, Key="code/raises.py", Body=_RAISING_SCRIPT.encode())

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-failfilter-"),
        releaseLabel="emr-7.0.0",
        type="SPARK",
        clientToken=ctx.unique_name("tok-"),
        maximumCapacity={"cpu": "8vCPU", "memory": "32GB", "disk": "200GB"},
        autoStartConfiguration={"enabled": True},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda a=app_id: _retire_application(ctx, emrs, a))
    _await(ctx, lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
           {"CREATED"}, "application", 180.0)

    good_out = f"s3://{bucket}/out/good/"
    raise_out = f"s3://{bucket}/out/raises/"
    good_id = _submit(ctx, emrs, app_id, role_arn, f"s3://{bucket}/code/good.py", good_out)
    ctx.on_cleanup(lambda j=good_id: _settle_job(ctx, emrs, app_id, j))
    raise_id = _submit(ctx, emrs, app_id, role_arn, f"s3://{bucket}/code/raises.py", raise_out)
    ctx.on_cleanup(lambda j=raise_id: _settle_job(ctx, emrs, app_id, j))

    def state_of(job_id):
        return emrs.get_job_run(applicationId=app_id, jobRunId=job_id)["jobRun"]["state"]

    good_state = _await(ctx, lambda: state_of(good_id), _TERMINAL, "succeeding job", _JOB_DEADLINE_S)
    raise_state = _await(ctx, lambda: state_of(raise_id), _TERMINAL, "raising job", _JOB_DEADLINE_S)
    assert good_state == "SUCCESS", f"the job whose script completes ended {good_state!r}, not 'SUCCESS'"
    assert raise_state == "FAILED", f"the job whose script raises ended {raise_state!r}, not 'FAILED'"

    failed = _listed(emrs, app_id, ["FAILED"])
    assert raise_id in failed, f"states=[FAILED] omitted the raising job; it listed {len(failed)} run(s)"
    assert good_id not in failed, "states=[FAILED] also listed the job that ended SUCCESS"
    assert failed[raise_id]["state"] == "FAILED", (
        f"the FAILED listing reports state {failed[raise_id]['state']!r} for the raising job"
    )
    details = failed[raise_id].get("stateDetails")
    assert isinstance(details, str) and "RuntimeError" in details and _RAISED in details, (
        f"the FAILED summary's stateDetails does not name the script's RuntimeError: {details!r}"
    )

    succeeded = _listed(emrs, app_id, ["SUCCESS"])
    assert good_id in succeeded, f"states=[SUCCESS] omitted the succeeding job; it listed {len(succeeded)}"
    assert raise_id not in succeeded, "states=[SUCCESS] also listed the job that ended FAILED"

    both = _listed(emrs, app_id, ["SUCCESS", "FAILED"])
    assert set(both) == {good_id, raise_id}, (
        f"states=[SUCCESS, FAILED] listed {len(both)} run(s); expected exactly this application's two jobs"
    )

    expected = str(sum(x * x for x in range(_SQUARES_N)))
    written = _read_text_parts(s3, bucket, "out/good/")
    assert written == [expected], f"the succeeding job wrote {written!r}; expected [{expected!r}]"
    leftovers = _keys(s3, bucket, "out/raises/")
    assert leftovers == [], f"the raising job left {len(leftovers)} object(s) under its output prefix"


def _make_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-emrs-ff-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket):
    """Empty the bucket, then delete it; a bucket already gone is fine."""
    try:
        for key in _keys(s3, bucket, ""):
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_job_role(ctx, bucket):
    """A job role EMR Serverless may assume, allowed to read and write this bucket only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emrs-ff-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "emr-serverless.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    return arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="bucket-access")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _submit(ctx, emrs, app_id, role_arn, entry_point, dest):
    """StartJobRun, retried a bounded number of times while the new role becomes assumable."""
    token = ctx.unique_name("tok-")
    for attempt in range(8):
        try:
            return emrs.start_job_run(
                applicationId=app_id, clientToken=token, executionRoleArn=role_arn,
                name=ctx.unique_name("sim2real-job-"), executionTimeoutMinutes=15,
                jobDriver={"sparkSubmit": {"entryPoint": entry_point,
                                           "entryPointArguments": [str(_SQUARES_N), dest],
                                           "sparkSubmitParameters": _SMALL_SPARK}},
                tags={"sim2real": CHECK},
            )["jobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError("StartJobRun retries exhausted")


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _await(ctx, read, wanted, what, cap_s):
    """Read until the value is in ``wanted``; the gap between reads grows from 2 s to 15 s."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    gap = 2.0
    while True:
        value = read()
        if value in wanted:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {sorted(wanted)}; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _listed(emrs, app_id, states):
    """Every ListJobRuns summary of the application under ``states``, keyed by job-run id."""
    found = {}
    for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id, states=states):
        for summary in page["jobRuns"]:
            found[summary["id"]] = summary
    return found


def _keys(s3, bucket, prefix):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(obj["Key"] for obj in page.get("Contents", []))
    return keys


def _read_text_parts(s3, bucket, prefix):
    """The stripped content of each non-empty Spark part file under ``prefix``."""
    texts = []
    for key in sorted(_keys(s3, bucket, prefix)):
        if key.rsplit("/", 1)[-1].startswith("part-"):
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode().strip()
            if body:
                texts.append(body)
    return texts


def _settle_job(ctx, emrs, app_id, job_id):
    """Cancel the job if it is still going, and wait until it is terminal."""
    state = emrs.get_job_run(applicationId=app_id, jobRunId=job_id)["jobRun"]["state"]
    if state not in _TERMINAL and state != "CANCELLING":
        try:
            emrs.cancel_job_run(applicationId=app_id, jobRunId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _await(ctx, lambda: emrs.get_job_run(applicationId=app_id, jobRunId=job_id)["jobRun"]["state"],
           _TERMINAL, "job run in teardown", 300.0)


def _retire_application(ctx, emrs, app_id):
    """Stop the application, delete it, and wait until it reports TERMINATED or is gone."""
    def state():
        try:
            return emrs.get_application(applicationId=app_id)["application"]["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    current = _await(ctx, state, {"CREATED", "STARTED", "STOPPED", "TERMINATED", "GONE"},
                     "application before stop", 300.0)
    if current == "STARTED":
        emrs.stop_application(applicationId=app_id)
        current = _await(ctx, state, {"STOPPED", "TERMINATED", "GONE"}, "application stop", 300.0)
    if current in ("CREATED", "STOPPED"):
        emrs.delete_application(applicationId=app_id)
    _await(ctx, state, {"TERMINATED", "GONE"}, "application delete", 300.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
