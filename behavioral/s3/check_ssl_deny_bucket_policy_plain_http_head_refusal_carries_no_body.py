"""ssl-deny-bucket-policy-plain-http-head-refusal-carries-no-body."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

import xml.etree.ElementTree as ET

import requests

CHECK = "ssl-deny-bucket-policy-plain-http-head-refusal-carries-no-body"
GROUP = "bucket-policy"
SERVICES = ["s3"]
#: S3 applies a bucket-policy change eventually; the poll ceiling for the deletion to take effect.
_POLICY_DEADLINE_S = 600

INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>Tenant Application</title></head>
<body><h1>Welcome</h1></body>
</html>"""


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:endpoint", "cap:c7")
def run(ctx) -> None:
    """A SecureTransport-deny bucket policy refuses a signed plain-HTTP GET with an AccessDenied
    body, and the identically signed plain-HTTP HEAD with no body at all, since HEAD never carries
    one; TLS keeps serving both verbs, and deleting the policy restores plain HTTP on both.
    """
    s3 = ctx.client("s3")
    bucket = _tenant_services_bucket(ctx, s3, "sim2real-cfmt-ssl-")
    key = "onyx-test/index.html"
    s3.put_object(Bucket=bucket, Key=key, Body=INDEX_HTML, ContentType="text/html")

    get_url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key},
                                        ExpiresIn=900)
    head_url = s3.generate_presigned_url("head_object", Params={"Bucket": bucket, "Key": key},
                                         ExpiresIn=900)
    assert get_url.startswith("https://") and head_url.startswith("https://"), (
        f"a presigned URL is not TLS: {get_url[:40]!r} {head_url[:40]!r}"
    )
    plain_get = "http://" + get_url[len("https://"):]
    plain_head = "http://" + head_url[len("https://"):]
    session = requests.Session()
    session.trust_env = False

    # Positive control, both verbs: the policy's Condition is on the scheme, not the verb, so
    # neither GET nor HEAD is touched over TLS.
    tls_get = session.get(get_url, timeout=20, verify=ctx.http_verify)
    assert tls_get.status_code == 200 and tls_get.content == INDEX_HTML, (
        f"the TLS GET was refused or wrong: {tls_get.status_code!r} {tls_get.content[:200]!r}"
    )
    tls_head = session.head(head_url, timeout=20, allow_redirects=True, verify=ctx.http_verify)
    assert tls_head.status_code == 200, f"the TLS HEAD was refused: {tls_head.status_code!r}"
    assert tls_head.headers.get("Content-Length") == str(len(INDEX_HTML)), (
        f"the TLS HEAD reported Content-Length {tls_head.headers.get('Content-Length')!r}, "
        f"expected {len(INDEX_HTML)!r}"
    )

    refused_get = session.get(plain_get, timeout=20)
    assert refused_get.status_code == 403, (
        f"the plain-HTTP GET was not refused: {refused_get.status_code!r} {refused_get.text[:200]!r}"
    )
    code = ET.fromstring(refused_get.text).findtext("Code")
    assert code == "AccessDenied", f"the plain-HTTP GET refusal reads {code!r}, expected 'AccessDenied'"
    message = ET.fromstring(refused_get.text).findtext("Message")
    # The request is SigV4-signed, so the refusal names the signing principal and the explicit
    # deny, not the generic "Access Denied" an unsigned request would get.
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    expected_message = (
        f"User: {caller_arn} is not authorized to perform: s3:GetObject on resource: "
        f'"arn:aws:s3:::{bucket}/{key}" with an explicit deny in a resource-based policy'
    )
    assert message == expected_message, (
        f"the plain-HTTP GET refusal message reads {message!r}, expected {expected_message!r}"
    )
    assert INDEX_HTML not in refused_get.content, "the GET refusal body carries the object's bytes"

    # The identically signed HEAD is refused the same way, but a HEAD response never carries a
    # body — so the refusal that names AccessDenied on GET is silent on HEAD: 403 and nothing else.
    refused_head = session.head(plain_head, timeout=20, allow_redirects=True)
    assert refused_head.status_code == 403, (
        f"the plain-HTTP HEAD was not refused: {refused_head.status_code!r}"
    )
    assert refused_head.content == b"", (
        f"the plain-HTTP HEAD refusal carries a body: {refused_head.content[:200]!r}"
    )

    # Repair the one thing: without the policy, plain HTTP is served again on both verbs.
    s3.delete_bucket_policy(Bucket=bucket)
    code, message = _error(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert (code, message) == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"the deleted policy still reads back ({code!r}, {message!r})"
    )
    served = _poll_until(lambda: _plain_get(session, plain_get), lambda r: r[0] == 200,
                         timeout_s=_POLICY_DEADLINE_S, interval_s=10,
                         description="the plain-HTTP GET to succeed once the policy is gone")
    assert served[1] == INDEX_HTML, f"the plain-HTTP GET returned {served[1][:80]!r}"
    head_status = _poll_until(
        lambda: session.head(plain_head, timeout=20, allow_redirects=True).status_code,
        lambda status: status == 200,
        timeout_s=_POLICY_DEADLINE_S, interval_s=10,
        description="the plain-HTTP HEAD to succeed once the policy is gone")
    assert head_status == 200, f"the plain-HTTP HEAD after repair still reads {head_status!r}"


def _plain_get(session, url: str) -> tuple:
    """(status, body) — a tuple so a timed-out poll quotes the refusal it kept getting."""
    resp = session.get(url, timeout=20)
    return resp.status_code, resp.content[:300]


# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _ssl_deny_policy(bucket: str) -> dict:
    """The estate's bucket policy: one statement denying every non-TLS request, nothing else."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyNonSSL",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _tenant_services_bucket(ctx, s3, prefix: str) -> str:
    """The estate's tenant-services bucket: versioned, SSE-S3, all four public-access blocks on,
    and the SSL-deny policy — with the paginated version-aware teardown registered first."""
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region whose CreateBucket REJECTS a
    # LocationConstraint; the check itself runs in whatever region the target is.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_deny_policy(bucket)))
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
