"""bucket-prefix-job-needs-list-bucket-as-well-as-get-object."""

from __future__ import annotations

import json
import mimetypes
import time

from behavioral_harness import tags

CHECK = "bucket-prefix-job-needs-list-bucket-as-well-as-get-object"
GROUP = "source-authorization"
SERVICES = ["amplify", "s3"]


@tags("axis:happy-path", "cap:c7", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Under a GetObject-only grant a BUCKET_PREFIX StartDeployment is accepted but its job FAILS,
    since publishing the prefix needs s3:ListBucket; adding ListBucket makes it SUCCEED."""
    amp = ctx.client("amplify")
    bucket = _source_bucket(ctx)
    keys = _seed(ctx, bucket)
    assert "src/index.html" in keys, f"seeded keys {keys!r}"
    _grant_amplify(ctx, bucket, actions=("s3:GetObject",))
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    source_url = f"s3://{bucket}/src/"

    # StartDeployment's pre-flight only reads index.html, which GetObject allows. The second run
    # starts after the first is terminal, so its FAILED is not the policy write still propagating.
    failed = []
    for attempt in (1, 2):
        summary = _start_from_s3(ctx, app_id, "main", source_url, "BUCKET_PREFIX")
        job = _wait_job(amp, app_id, "main", summary["jobId"])
        assert job["summary"]["status"] == "FAILED", (
            f"GetObject-only deployment {attempt} ended {job['summary']['status']!r}, expected "
            f"FAILED; steps {[(s['stepName'], s['status']) for s in job.get('steps', [])]!r}"
        )
        failed.append(summary["jobId"])

    # Positive control: add ListBucket. The new policy is eventually consistent, so redeploy (bounded)
    # until a job succeeds; a deployment that keeps failing past the deadline is the finding.
    _grant_amplify(ctx, bucket, actions=("s3:ListBucket",))
    deadline = time.monotonic() + _GRANT_DEADLINE_S
    while True:
        summary = _start_from_s3(ctx, app_id, "main", source_url, "BUCKET_PREFIX")
        status = _wait_job(amp, app_id, "main", summary["jobId"])["summary"]["status"]
        if status == "SUCCEED" or time.monotonic() > deadline:
            break
    assert status == "SUCCEED", f"with ListBucket added the deployment still ended {status!r}"
    jobs = amp.list_jobs(appId=app_id, branchName="main")["jobSummaries"]
    by_id = {j["jobId"]: j["status"] for j in jobs}
    assert all(by_id.get(j) == "FAILED" for j in failed), (
        f"ListJobs does not keep the GetObject-only jobs as FAILED: {by_id!r}"
    )
    assert jobs[0]["jobId"] == summary["jobId"] and jobs[0]["status"] == "SUCCEED", (
        f"ListJobs' newest job is not the succeeded one: {jobs[0]!r}"
    )


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a throttled create waits for the quota to refill rather than fail.
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
_GRANT_DEADLINE_S = 240.0
_CREATE_APP_DEADLINE_S = 1500.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; that refusal
    is retried with a bounded backoff, and every other refusal is raised as the finding it is.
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


def _error_code(fn) -> str:
    """The error code fn() raises. A SUCCESS raises: the target accepted what AWS refuses."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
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


#: The three seeded objects; the leading newline is part of each body. index.html references
#: assets/main.css and build/app.bundle.js while the files live under styles/ and scripts/, a
#: deliberate misalignment.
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
    """Put the seed objects with a Content-Type derived from the extension."""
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
    """Delete every version and delete marker, then the bucket; only NoSuchBucket is tolerated."""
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
