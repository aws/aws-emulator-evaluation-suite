"""file-map-deployment-uploads-each-s3-file-by-its-own-url-and-serves-them."""

from __future__ import annotations

import hashlib
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "file-map-deployment-uploads-each-s3-file-by-its-own-url-and-serves-them"
GROUP = "hosting-from-s3"
SERVICES = ["amplify", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreateDeployment with a fileMap of path to MD5 hands back one upload URL per mapped path, and the
    files read from S3 and PUT individually to those URLs are served byte for byte at their paths once
    StartDeployment succeeds: a site can be deployed file by file, without a zip.
    """
    amp = ctx.client("amplify")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    marker = ctx.unique_name("sim2real-")
    seed = {"index.html": f'<html><head><link rel="stylesheet" href="styles/main.css"></head>'
                          f"<body>{marker}</body></html>",
            "styles/main.css": f"body {{ margin: 0; }} /* {marker} */"}
    for key, body in seed.items():
        s3.put_object(Bucket=bucket, Key=f"src/{key}", Body=body.encode())
    files = {key: s3.get_object(Bucket=bucket, Key=f"src/{key}")["Body"].read() for key in seed}
    assert files == {k: v.encode() for k, v in seed.items()}, "GetObject must return the seeded bytes"

    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    file_map = {key: hashlib.md5(body).hexdigest() for key, body in files.items()}  # noqa: S324 - API contract
    dep = amp.create_deployment(appId=app_id, branchName="main", fileMap=file_map)
    urls = dep.get("fileUploadUrls")
    assert isinstance(urls, dict) and sorted(urls) == sorted(file_map), (
        f"a fileMap deployment must return one upload URL per mapped path {sorted(file_map)!r}, "
        f"got {sorted(urls) if isinstance(urls, dict) else urls!r}"
    )
    assert len(set(urls.values())) == len(urls), (
        f"each mapped path must get its own distinct upload URL, got {len(set(urls.values()))} "
        f"distinct URLs for {len(urls)} paths: {urls!r}"
    )
    for key, body in files.items():
        target, headers = ctx.endpoint_route(urls[key])
        resp = requests.put(target, data=body, headers=headers, timeout=60, verify=ctx.http_verify)
        assert resp.status_code == 200, f"the PUT of {key} to its upload URL returned HTTP {resp.status_code}"

    amp.start_deployment(appId=app_id, branchName="main", jobId=dep["jobId"])
    status = _wait_job(amp, app_id, "main", dep["jobId"])["summary"]["status"]
    assert status == "SUCCEED", f"the fileMap deployment ended {status!r}"

    root = _branch_url(ctx, app_id, "main")
    _get_until(ctx, root, files["index.html"], "the branch root serving index.html")
    _get_until(ctx, root + "styles/main.css", files["styles/main.css"], "styles/main.css served at its path")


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
