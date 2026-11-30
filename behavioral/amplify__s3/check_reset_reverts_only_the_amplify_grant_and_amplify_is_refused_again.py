"""reset-reverts-only-the-amplify-grant-and-amplify-is-refused-again."""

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

CHECK = "reset-reverts-only-the-amplify-grant-and-amplify-is-refused-again"
GROUP = "environment-fidelity"
SERVICES = ["amplify", "s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A revert that drops only the Amplify grant statement, restores the seed objects and clears
    every version and delete marker, must leave Amplify refusing the bucket again — proof Amplify
    re-reads the bucket policy per call rather than caching an earlier allow.
    """
    amp = ctx.client("amplify")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx)
    _seed(ctx, bucket)
    _grant_amplify(ctx, bucket)
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    summary = _start_from_s3(ctx, app_id, "main", f"s3://{bucket}/src/", "BUCKET_PREFIX")
    job = _wait_job(amp, app_id, "main", summary["jobId"])
    assert job["summary"]["status"] == "SUCCEED", f"granted deploy ended {job['summary']['status']!r}"

    # The "agent" also rewrote the index and deleted a seed object (a delete marker).
    s3.put_object(Bucket=bucket, Key="src/index.html", Body=b"<html>agent edit</html>")
    s3.delete_object(Bucket=bucket, Key="scripts/app.js")

    _reset(ctx, bucket)
    versions = s3.list_object_versions(Bucket=bucket)
    live = sorted(v["Key"] for v in versions.get("Versions") or [])
    markers = versions.get("DeleteMarkers") or []
    assert live == sorted(SEED), f"after reset the bucket holds versions of {live!r}"
    assert markers == [], f"reset left delete markers: {[m['Key'] for m in markers]!r}"
    for key, body in SEED.items():
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == body.encode("utf-8"), f"{key} after reset holds {got[:60]!r}"
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert policy["Statement"] == _baseline_policy(bucket)["Statement"], (
        f"reset left statements {policy['Statement']!r}, expected only the SSL Deny"
    )

    # Observable through Amplify: refused once the revert propagates.
    refused = _refused_code(amp, app_id, f"s3://{bucket}/src/")
    expected = (
        "UnauthorizedException",
        "The bucket policy is either missing or has insufficient permissions for this operation",
    )
    assert refused == expected, (
        f"after the grant was reverted StartDeployment must be refused with {expected!r}; "
        f"got {refused!r}"
    )


def _reset(ctx, bucket: str) -> None:
    """Empty every version and delete marker, re-seed, then drop only the Amplify grant statement."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    _seed(ctx, bucket)
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    kept = [s for s in policy["Statement"] if not _grants_amplify(s)]
    policy["Statement"] = kept
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _grants_amplify(statement: dict) -> bool:
    principal = statement.get("Principal")
    if not isinstance(principal, dict):
        return False
    service = principal.get("Service") or []
    if isinstance(service, str):
        service = [service]
    return AMPLIFY_PRINCIPAL in service


def _refused_code(amp, app_id: str, source_url: str) -> tuple:
    """Poll StartDeployment until it is refused: a revert is eventually consistent, so a call that
    still succeeds is retried (its job is harmless and dies with the app)."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _GRANT_DEADLINE_S
    while True:
        try:
            amp.start_deployment(appId=app_id, branchName="main", sourceUrl=source_url,
                                 sourceUrlType="BUCKET_PREFIX")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "BadRequestException" or "pending" not in str(exc).lower():
                return code, exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"StartDeployment still accepted after {_GRANT_DEADLINE_S}s")
        time.sleep(5.0)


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
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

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


#: The three seed objects, with the leading newline kept as part of each body. index.html
#: references assets/main.css and build/app.bundle.js while the files live under styles/ and
#: scripts/ — the deliberate misalignment is the deployment's starting condition.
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
    """A private, versioned, tagged frontend source bucket: SSE-S3, all public access blocked, and
    an enforce-SSL Deny statement. Its emptying delete is registered at once."""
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
    """Put the seed objects with the Content-Type derived from each key's extension."""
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
    """Delete every version and delete marker, then the bucket. Never raises: an on_cleanup slot."""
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
