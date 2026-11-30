"""two-branches-deployed-from-different-bucket-prefixes-each-serve-their-own-index."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "two-branches-deployed-from-different-bucket-prefixes-each-serve-their-own-index"
GROUP = "hosting-from-s3"
SERVICES = ["amplify", "s3"]

AMPLIFY_PRINCIPAL = "amplify.amazonaws.com"
_GRANT_DEADLINE_S = 240.0


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """Two branches of one app, each deployed with StartDeployment from its own BUCKET_PREFIX in the same
    bucket, serve their own prefix's index.html at their own branch URL: a deployment is scoped to its
    branch, so a staging deploy never replaces what production serves.
    """
    amp = ctx.client("amplify")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    marker = ctx.unique_name("sim2real-")
    pages = {"main": f"<html><body>production {marker}</body></html>".encode(),
             "staging": f"<html><body>staging {marker}</body></html>".encode()}
    prefixes = {"main": "src/", "staging": "staging/"}
    for branch, prefix in prefixes.items():
        s3.put_object(Bucket=bucket, Key=f"{prefix}index.html", Body=pages[branch], ContentType="text/html")
    _grant_amplify(s3, bucket)

    app_id = _create_app(ctx)["appId"]
    jobs = {}
    for branch, prefix in prefixes.items():
        amp.create_branch(appId=app_id, branchName=branch)
        jobs[branch] = _start_from_s3(amp, app_id, branch, f"s3://{bucket}/{prefix}")["jobId"]
    for branch, job_id in jobs.items():
        job = _wait_job(amp, app_id, branch, job_id)
        status = job["summary"]["status"]
        assert status == "SUCCEED", f"the {branch} deployment from {prefixes[branch]} ended {status!r}"
        want_source = f"s3://{bucket}/{prefixes[branch]}"
        got_source = job["summary"].get("sourceUrl")
        assert got_source == want_source, (
            f"branch {branch} job records sourceUrl {got_source!r}, deployed {want_source!r}"
        )
        got_type = job["summary"].get("sourceUrlType")
        assert got_type == "BUCKET_PREFIX", f"branch {branch} job records sourceUrlType {got_type!r}"
        active = amp.get_branch(appId=app_id, branchName=branch)["branch"].get("activeJobId", "")
        assert active.lstrip("0") == job_id, (
            f"branch {branch} must report its own job {job_id} as active, got {active!r}"
        )

    for branch in prefixes:
        url = _branch_url(ctx, app_id, branch)
        _get_until(ctx, url, pages[branch], f"branch {branch} serving {prefixes[branch]}index.html")
    # Re-read main after staging converged: the second deployment must not have replaced it.
    got = _get(ctx, _branch_url(ctx, app_id, "main"))
    assert got == (200, pages["main"]), f"main must still serve its own page, got {got[0]!r} {got[1][:160]!r}"


def _grant_amplify(s3, bucket: str) -> None:
    """Append the statement letting the Amplify service principal list and read the bucket."""
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    policy["Statement"].append({
        "Sid": "AmplifyRead", "Effect": "Allow", "Principal": {"Service": AMPLIFY_PRINCIPAL},
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _start_from_s3(amp, app_id: str, branch: str, source_url: str) -> dict:
    """StartDeployment from a bucket prefix; a just-written grant may still read as Unauthorized, so that
    one refusal is retried within a bound and any other raises."""
    deadline = time.monotonic() + _GRANT_DEADLINE_S
    while True:
        try:
            return amp.start_deployment(appId=app_id, branchName=branch, sourceUrl=source_url,
                                        sourceUrlType="BUCKET_PREFIX")["jobSummary"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException" or time.monotonic() > deadline:
                raise
        time.sleep(5.0)


#: CreateApp is throttled account-wide ("Rate exceeded"); that one refusal is retried within this budget.
_CREATE_APP_DEADLINE_S = 1500.0
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


def _create_app(ctx) -> dict:
    """CreateApp under a sim2real name; its delete, which raises on failure, registered at once."""
    amp = ctx.client("amplify")
    deadline = time.monotonic() + _CREATE_APP_DEADLINE_S
    delay = 10.0
    while True:
        try:
            app = amp.create_app(name=ctx.unique_name("sim2real-amp-"), tags={"sim2real": CHECK})["app"]
            break
        except ClientError as exc:
            throttled = exc.response["Error"]["Code"] == "BadRequestException" and "Rate exceeded" in str(exc)
            if not throttled or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 60.0)
    app_id = app["appId"]

    def drop() -> None:
        try:
            amp.delete_app(appId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(drop)
    return app


def _wait_job(amp, app_id: str, branch: str, job_id: str) -> dict:
    """Poll GetJob to a terminal status; return the whole job record."""
    deadline = time.monotonic() + _JOB_DEADLINE_S
    while True:
        job = amp.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]
        status = job["summary"]["status"]
        if status in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} on {branch} still {status!r} after {_JOB_DEADLINE_S}s")
        time.sleep(3.0)


def _branch_url(ctx, app_id: str, branch: str) -> str:
    """The branch's hosting URL, built from what the API reports (displayName + defaultDomain)."""
    amp = ctx.client("amplify")
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    display = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    return f"https://{display}.{domain}/"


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


def _bucket(ctx) -> str:
    """A private, versioned, tagged source bucket with an SSL-only policy; its emptying delete raises on failure."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-amp-src-")
    # us-east-1 is the one region whose CreateBucket refuses an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(drop)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    return bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
