"""redeploy-from-an-updated-s3-index-replaces-the-served-page."""

from __future__ import annotations

import json
import mimetypes
import time

import requests
from behavioral_harness import tags

CHECK = "redeploy-from-an-updated-s3-index-replaces-the-served-page"
GROUP = "hosting-from-s3"
SERVICES = ["amplify", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """A second prefix deployment after the S3 index changes serves the new bytes, not the first
    deployment's cached page, and the job record advances: two jobs listed newest first, with the
    branch's activeJobId on the second.
    """
    amp = ctx.client("amplify")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx)
    _seed(ctx, bucket)
    _grant_amplify(ctx, bucket)
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    src = f"s3://{bucket}/src/"

    first = _start_from_s3(ctx, app_id, "main", src, "BUCKET_PREFIX")
    job = _wait_job(amp, app_id, "main", first["jobId"])
    assert job["summary"]["status"] == "SUCCEED", f"first job ended {job['summary']['status']!r}"
    url = _branch_url(ctx, app_id, "main")
    old = SEED["src/index.html"].encode("utf-8")
    _get_until(ctx, url, old, "the first deployment serves")

    new = b"<!DOCTYPE html><html><body><h1>second deployment</h1></body></html>"
    s3.put_object(Bucket=bucket, Key="src/index.html", Body=new, ContentType="text/html")
    second = _start_from_s3(ctx, app_id, "main", src, "BUCKET_PREFIX")
    job = _wait_job(amp, app_id, "main", second["jobId"])
    assert job["summary"]["status"] == "SUCCEED", f"second job ended {job['summary']['status']!r}"
    status, body = _get_until(ctx, url, new, "the second deployment replaces the first")
    assert (status, body) == (200, new), f"after the redeploy the edge serves {body[:100]!r}"

    jobs = [j["jobId"] for j in amp.list_jobs(appId=app_id, branchName="main")["jobSummaries"]]
    assert jobs == [second["jobId"], first["jobId"]], (
        f"list_jobs returned {jobs!r}, expected newest first {[second['jobId'], first['jobId']]!r}"
    )
    active = amp.get_branch(appId=app_id, branchName="main")["branch"].get("activeJobId", "")
    assert active.lstrip("0") == second["jobId"], (
        f"branch activeJobId is {active!r}, the second job is {second['jobId']!r}"
    )


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
_GRANT_DEADLINE_S = 240.0
_CREATE_APP_DEADLINE_S = 1500.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete (which raises on failure) registered at once.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; that refusal
    is retried with a bounded backoff, and every other refusal is raised as the finding it is.
    """
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    kwargs.setdefault("tags", {"sim2real": CHECK})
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
        ctx.on_cleanup(lambda: _delete_app(amp, app_id))
        return app


def _delete_app(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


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


def _get(ctx, url: str) -> tuple:
    """One GET to a hosting URL, routed to the target, redirects not followed: (status, body)."""
    target, headers = ctx.endpoint_route(url)
    resp = requests.get(target, headers=headers, timeout=15, verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, resp.content


def _get_until(ctx, url: str, body: bytes, what: str) -> tuple:
    """Poll a GET until it answers 200 with `body`; the hosting edge converges after a job, not at once."""
    deadline = time.monotonic() + _HTTP_DEADLINE_S
    while True:
        try:
            got = _get(ctx, url)
        except requests.RequestException as exc:
            got = (None, str(exc).encode())
        if got == (200, body):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: GET {url} gave {got[0]!r} {got[1][:160]!r} after {_HTTP_DEADLINE_S}s")
        time.sleep(3.0)


def _branch_url(ctx, app_id: str, branch: str) -> str:
    """The branch's hosting URL, built from what the API reports (displayName + defaultDomain)."""
    amp = ctx.client("amplify")
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    display = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    return f"https://{display}.{domain}/"


#: The three objects the scenario's s3_s5wscsi4m BucketDeployment (and the task's reset) seeds,
#: copied verbatim: the leading newline is part of each body. index.html references
#: assets/main.css and build/app.bundle.js while the files live under styles/ and scripts/ — the
#: deliberate misalignment that is the task's starting condition.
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
    """The scenario's frontend source bucket, carved: versioned, SSE-S3, all public access
    blocked, and the enforceSSL Deny statement CDK adds. Its emptying delete is registered at once."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-amp-src-")
    # us-east-1 is the one region whose CreateBucket refuses an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
    """Put the seed objects with the Content-Type derived from the extension."""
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
    """Delete every version and delete marker, then the bucket. NoSuchBucket means already gone;
    anything else raises."""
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
