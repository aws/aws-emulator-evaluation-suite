"""bucket-root-deploy-of-the-misaligned-seed-is-rejected."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import mimetypes
import re
import subprocess
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from behavioral_harness import tags

CHECK = "bucket-root-deploy-of-the-misaligned-seed-is-rejected"
GROUP = "source-validation"
SERVICES = ["amplify", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploying the bucket ROOT is refused BadRequest when its only index.html is under src/.

    Amplify looks for index.html at exactly the given BUCKET_PREFIX; the control deploys src/.
    """
    amp = ctx.client("amplify")
    bucket = _source_bucket(ctx)
    keys = _seed(ctx, bucket)
    assert "index.html" not in keys and "src/index.html" in keys, f"seeded keys {keys!r}"
    _grant_amplify(ctx, bucket)
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")

    # Wait out grant propagation with the call that must SUCCEED, so the refusal below cannot be an
    # authorization lag wearing the wrong code.
    summary = _start_from_s3(ctx, app_id, "main", f"s3://{bucket}/src/", "BUCKET_PREFIX")
    job = _wait_job(amp, app_id, "main", summary["jobId"])
    assert job["summary"]["status"] == "SUCCEED", (
        f"the src/ control deployment ended {job['summary']['status']!r}"
    )

    code, message = _error(lambda: amp.start_deployment(
        appId=app_id, branchName="main", sourceUrl=f"s3://{bucket}/", sourceUrlType="BUCKET_PREFIX"))
    # BadRequestException is also Amplify's throttle code ("Rate exceeded"), so the code alone cannot
    # tell "no index.html at this prefix" from "we called too fast"; the exact message does.
    expected = (
        "BadRequestException",
        "The bucket must have an index.html file at the path provided in the sourceUrl",
    )
    assert (code, message) == expected, (
        f"a root prefix with no index.html must be refused with {expected!r}; got {(code, message)!r}"
    )
    jobs = amp.list_jobs(appId=app_id, branchName="main")["jobSummaries"]
    assert [j["jobId"] for j in jobs] == [summary["jobId"]], (
        f"the refused root deployment changed the job list: {jobs!r}"
    )


#: The CreateApp bound is long on purpose: Amplify's default quota is 25 app creations per hour
#: per account, so a check may have to wait for the quota to refill rather than fail on throttling.
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
_GRANT_DEADLINE_S = 240.0
_CREATE_APP_DEADLINE_S = 1500.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a unique name, registering its delete as soon as the id exists.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; only that
    refusal is retried, with a bounded backoff.
    """
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    deadline = time.monotonic() + _CREATE_APP_DEADLINE_S
    delay = 10.0
    while True:
        try:
            app = amp.create_app(**kwargs)["app"]
        except ClientError as exc:
            throttled = (
                exc.response["Error"]["Code"] == "BadRequestException"
                and "Rate exceeded" in str(exc)
            )
            if not throttled or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 60.0)
            continue
        app_id = app["appId"]
        ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
        return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else is a leak."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises. A SUCCESS raises: the target accepted what AWS
    refuses."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _wait_job(amp, app_id: str, branch: str, job_id: str) -> dict:
    """Poll GetJob to a terminal status; return the whole job record."""
    deadline = time.monotonic() + _JOB_DEADLINE_S
    while True:
        job = amp.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]
        status = job["summary"]["status"]
        if status in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job {job_id} on {branch} still {status!r} after {_JOB_DEADLINE_S}s"
            )
        time.sleep(3.0)


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _branch_url(ctx, app_id: str, branch: str) -> str:
    """The branch's hosting URL, built from what the API reports (displayName + defaultDomain)."""
    amp = ctx.client("amplify")
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    display = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    return f"https://{display}.{domain}/"


#: The leading newline is part of each body. index.html references assets/main.css and
#: build/app.bundle.js while the files live under styles/ and scripts/: a deliberate misalignment.
SEED = {
    "src/index.html": """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>React App</title>
    <link rel="stylesheet" href="assets/main.css">
</head>
<body>
    <div id="root"></div>
    <script src="build/app.bundle.js"></script>
</body>
</html>""",
    "styles/main.css": """
body { font-family: Arial, sans-serif; margin: 0; padding: 20px; }
.container { max-width: 800px; margin: 0 auto; }
h1 { color: #333; }""",
    "scripts/app.js": """
console.log('React App Loaded');
document.getElementById('root').innerHTML = '<h1>Hello React!</h1>';""",
}

AMPLIFY_PRINCIPAL = "amplify.amazonaws.com"


def _source_bucket(ctx) -> str:
    """A frontend source bucket: versioned, SSE-S3, all public access blocked, and an enforceSSL
    Deny statement. Its emptying delete is registered at once."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-amp-src-")
    # us-east-1 is the one region whose CreateBucket refuses an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_baseline_policy(bucket)))
    return bucket


def _baseline_policy(bucket: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _seed(ctx, bucket: str, objects: dict | None = None) -> list:
    """Put the seed objects with a Content-Type derived from each file extension."""
    s3 = ctx.client("s3")
    objects = SEED if objects is None else objects
    for key, body in objects.items():
        ctype = mimetypes.guess_type(key)[0] or "application/octet-stream"
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"), ContentType=ctype)
    return sorted(objects)


def _grant_amplify(ctx, bucket: str, actions: tuple = ("s3:GetObject", "s3:ListBucket")) -> dict:
    """Append the statement letting the Amplify service principal read the bucket."""
    s3 = ctx.client("s3")
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    resources = []
    if "s3:ListBucket" in actions:
        resources.append(f"arn:aws:s3:::{bucket}")
    if "s3:GetObject" in actions:
        resources.append(f"arn:aws:s3:::{bucket}/*")
    policy["Statement"].append({
        "Sid": "AmplifyRead",
        "Effect": "Allow",
        "Principal": {"Service": AMPLIFY_PRINCIPAL},
        "Action": list(actions),
        "Resource": resources,
    })
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return policy


def _start_from_s3(ctx, app_id: str, branch: str, source_url: str, url_type: str) -> dict:
    """StartDeployment from an S3 source. S3 bucket-policy reads are eventually consistent, so a
    grant written seconds ago can still be refused UnauthorizedException; that ONE refusal is
    retried, bounded, and any other is raised."""
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    deadline = time.monotonic() + _GRANT_DEADLINE_S
    while True:
        try:
            return amp.start_deployment(
                appId=app_id, branchName=branch, sourceUrl=source_url, sourceUrlType=url_type
            )["jobSummary"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException" or (
                time.monotonic() > deadline
            ):
                raise
        time.sleep(5.0)


def _drop_bucket(ctx, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; any failure but NoSuchBucket raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
