"""fgac-job-run-system-logs-url-downloads-the-logs-object-from-s3."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from xml.etree import ElementTree

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fgac-job-run-system-logs-url-downloads-the-logs-object-from-s3"
GROUP = "system-logs"
SERVICES = ["glue", "s3"]

_GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED"}
_SPARK_SCRIPT = (
    "from pyspark.sql import SparkSession\n"
    "session = SparkSession.builder.getOrCreate()\n"
    "assert session.range(5).count() == 5\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _budget(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 120.0))


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-syslog-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, iam, bucket, caller_arn):
    """Runtime role for the job; the caller is trusted too so it can prove the grants are live."""
    name = ctx.unique_name("sim2real-xsvc-syslog-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": caller_arn}, "Action": "sts:AssumeRole"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY),
                             "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="script-read", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-read"),
                             "NoSuchEntity"))
    return arn


def _role_reads_script(ctx, role_arn, bucket, key):
    """Assume the role and read the script, so the run starts only once IAM serves the grants."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="grant-probe",
                                    DurationSeconds=900)["Credentials"]
            probe = ctx.client("s3", creds={"aws_access_key_id": creds["AccessKeyId"],
                                            "aws_secret_access_key": creds["SecretAccessKey"],
                                            "aws_session_token": creds["SessionToken"]})
            probe.get_object(Bucket=bucket, Key=key)["Body"].read()
            return
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] not in ("AccessDenied", "403"):
                raise
            time.sleep(min(2 ** attempt, 16))


def _delete_job(ctx, glue, job):
    """Stop any live run and wait until every run is terminal, then delete the job."""
    try:
        runs = glue.get_job_runs(JobName=job)["JobRuns"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return
        raise
    live = [r["Id"] for r in runs if r["JobRunState"] not in _TERMINAL]
    if live:
        glue.batch_stop_job_run(JobName=job, JobRunIds=live)
        for rid in live:
            _wait_for(lambda r=rid: glue.get_job_run(JobName=job, RunId=r)["JobRun"]["JobRunState"],
                      lambda s: s in _TERMINAL, f"run {rid} stopped", _budget(ctx, 300.0))
    glue.delete_job(JobName=job)


def _forge_signature(url):
    """The same presigned URL with the last hex digit of its signature changed."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    swapped = []
    for key, value in query:
        if key == "X-Amz-Signature":
            value = value[:-1] + ("0" if value[-1] != "0" else "1")
        swapped.append((key, value))
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(swapped)))


def _fetch_logs(ctx, glue, job, run_id):
    """Ask for the logs URL and download it until the object is there and non-empty."""

    def attempt():
        url = glue.get_system_logs_for_job_run(JobName=job, RunId=run_id)["SystemLogsUrl"]
        got = requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=60)
        return url, got

    return _wait_for(attempt, lambda pair: pair[1].status_code == 200 and len(pair[1].content) > 0,
                     "a non-empty system logs object", _budget(ctx, 420.0))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """GetSystemLogsForJobRun on a fine-grained access Spark job run returns a presigned Amazon S3
    URL that downloads the system profile's log object, and S3 refuses that URL once its signature
    is altered.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/debugging-fgac-jobs-sessions.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    script_key = "scripts/count.py"
    s3.put_object(Bucket=bucket, Key=script_key, Body=_SPARK_SCRIPT.encode())
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    role_arn = _make_role(ctx, iam, bucket, caller)
    _role_reads_script(ctx, role_arn, bucket, script_key)

    job = ctx.unique_name("sim2real-xsvc-syslog-")
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/{script_key}",
                 "PythonVersion": "3"},
        GlueVersion="5.0",
        WorkerType="G.1X",
        NumberOfWorkers=4,
        Timeout=15,
        MaxRetries=0,
        DefaultArguments={"--enable-lakeformation-fine-grained-access": "true"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_job(ctx, glue, job))

    run_id = glue.start_job_run(JobName=job)["JobRunId"]
    assert re.fullmatch(r"jr_[0-9a-f]{64}", run_id), f"JobRunId {run_id!r} is not jr_ and 64 hex digits"
    final = _wait_for(lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL, f"job run {run_id} terminal",
                      _budget(ctx, 900.0))
    assert final["JobRunState"] == "SUCCEEDED", (
        f"job run ended {final['JobRunState']!r}, expected SUCCEEDED: {final.get('ErrorMessage')!r}"
    )

    url, got = _fetch_logs(ctx, glue, job, run_id)
    text = got.text
    segments = urllib.parse.unquote(urllib.parse.urlsplit(url).path).split("/")
    refused = requests.get(_forge_signature(ctx.endpoint_url(url)), verify=ctx.http_verify,
                           timeout=60)
    assert "system" in segments, f"SystemLogsUrl path has no system segment; {len(segments)} segments"
    under_system = segments[segments.index("system") + 1:]
    want_run = ["jobs", job, "jobRun", run_id]
    assert any(under_system[i:i + 4] == want_run for i in range(len(under_system))), (
        "SystemLogsUrl path under its system segment does not name jobs/<job>/jobRun/<run id>"
    )
    ctype = got.headers.get("Content-Type")
    assert ctype == "text/plain", f"system logs object served as {ctype!r}, expected 'text/plain'"
    assert run_id in text, (
        f"downloaded system logs ({len(text.splitlines())} lines) never name the job run id"
    )
    assert refused.status_code == 403, (
        f"the URL with an altered signature answered {refused.status_code}, expected 403"
    )
    error = ElementTree.fromstring(refused.content)
    got_error = (error.findtext("Code"), error.findtext("Message"))
    want_error = ("SignatureDoesNotMatch", "The request signature we calculated does not match the "
                  "signature you provided. Check your key and signing method.")
    assert got_error == want_error, f"altered signature refused with {got_error!r}, expected {want_error!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
