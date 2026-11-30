"""simulate-principal-policy-resource-policy-secure-transport-deny-overrides-the-named-grant."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "simulate-principal-policy-resource-policy-secure-transport-deny-overrides-the-named-grant"
GROUP = "policy-evaluation"
SERVICES = ["iam", "s3"]

_KEY = "test-data.json"
_BODY = b'{"message": "Profile access test file", "testData": {"id": 1, "status": "active"}}'


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:data-plane", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Simulating a bucket policy that names a user but denies plaintext transport: aws:SecureTransport false is explicitDeny, true is allowed.

    Both decisions are matched to resource-policy statements, and the user's real TLS GetObject agrees with the allowed one.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3, "sim2real-bap-")
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ContentType="application/json")
    dev, dev_arn = _mint_user(ctx, iam, "sim2real-bap-dev-")
    obj = f"arn:aws:s3:::{bucket}/{_KEY}"
    _put_bucket_policy(s3, bucket, {"Version": "2012-10-17", "Statement": [
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": {"AWS": "*"},
         "Action": "s3:*", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Sid": "AllowDevProfileRead", "Effect": "Allow", "Principal": {"AWS": dev_arn},
         "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]})
    policy = s3.get_bucket_policy(Bucket=bucket)["Policy"]

    def decide(secure: str) -> dict:
        res = iam.simulate_principal_policy(
            PolicySourceArn=dev_arn, ActionNames=["s3:GetObject"], ResourceArns=[obj],
            ResourcePolicy=policy, ResourceOwner=f"arn:aws:iam::{ctx.account}:root",
            ContextEntries=[{"ContextKeyName": "aws:SecureTransport",
                             "ContextKeyValues": [secure], "ContextKeyType": "boolean"}],
        )["EvaluationResults"]
        assert len(res) == 1, f"one action on one resource yields one result; got {len(res)}"
        return res[0]

    tls = _poll(lambda: decide("true"), lambda r: r["EvalDecision"] == "allowed",
                timeout_s=60, interval_s=5, description="the TLS context is allowed")
    plain = decide("false")
    assert plain["EvalDecision"] == "explicitDeny", (
        f"the plaintext context must hit the resource policy's Deny; got {plain['EvalDecision']!r}"
    )
    for label, result in (("allowed", tls), ("explicitDeny", plain)):
        kinds = {m["SourcePolicyType"] for m in result["MatchedStatements"]}
        assert kinds == {"Resource Policy"}, (
            f"the {label} decision comes from the bucket policy alone, so every matched statement "
            f"is of type 'Resource Policy'; got {sorted(kinds)!r}"
        )

    dev_key = _mint_key(ctx, iam, dev)
    as_dev = _signing_as(ctx, "s3", dev_key)
    read = _poll(lambda: _signed(lambda: as_dev.get_object(Bucket=bucket, Key=_KEY)["Body"].read()),
                 lambda r: r[0] == "OK", timeout_s=240, interval_s=5,
                 description="the named user's real TLS GetObject is admitted")
    assert read == ("OK", _BODY), f"the real TLS read must return the object's bytes; got {read!r}"

    # The simulator's explicitDeny for a plaintext context is advisory until a real plaintext
    # request is actually refused; a presigned URL downgraded to http:// is that request, since the
    # SigV4 signature covers host/path/query and not the scheme.
    plain_url = _as_http(_presign_as(ctx, dev_key, bucket, _KEY))
    status, body = _poll(lambda: _http("GET", plain_url), lambda r: r[0] == 403,
                          timeout_s=90, interval_s=3,
                          description="the named user's plaintext GetObject is refused")
    assert (status, _xml_code(body)) == (403, "AccessDenied"), (
        f"a plaintext GetObject under the SecureTransport Deny must answer HTTP 403 AccessDenied; "
        f"got HTTP {status} {body[:300]!r}"
    )
    assert b"explicit deny" in body, (
        f"the plaintext refusal must name the explicit deny; got {body[:300]!r}"
    )
    assert _BODY not in body, "the refused plaintext GetObject must not leak the object's bytes"


_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded poll on an observable condition; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _make_bucket(ctx, s3, prefix: str, *, versioned: bool = False) -> str:
    """A tagged bucket with every Block Public Access flag on; its teardown is registered at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one tagged IAM user with no policy and register its teardown. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Remove what makes DeleteUser raise DeleteConflict, then the user; raise unless already gone."""
    try:
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _put_bucket_policy(s3, bucket: str, document: dict, *, timeout_s=120, interval_s=4) -> None:
    """Attach a policy, retrying only MalformedPolicy while freshly created principals propagate."""
    deadline = time.monotonic() + timeout_s
    body = json.dumps(document)
    while True:
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=body)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _mint_key(ctx, iam, user: str) -> dict:
    """An access key for ``user``; deleted on cleanup before the user (LIFO)."""
    key = iam.create_access_key(UserName=user)["AccessKey"]

    def drop() -> None:
        try:
            iam.delete_access_key(UserName=user, AccessKeyId=key["AccessKeyId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    return key


def _signing_as(ctx, service: str, key: dict):
    """A client signing as the key's owner, on this target's endpoint and region."""
    return ctx.client(service, creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})


def _presign_as(ctx, key: dict, bucket: str, obj_key: str) -> str:
    """An https GetObject URL, SigV4-presigned as ``key``'s owner; path-style so the host matches
    the credential's region regardless of addressing style."""
    client = ctx.client("s3", creds={"aws_access_key_id": key["AccessKeyId"],
                                     "aws_secret_access_key": key["SecretAccessKey"]},
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    return client.generate_presigned_url(
        "get_object", Params={"Bucket": bucket, "Key": obj_key}, ExpiresIn=600)


def _as_http(url: str) -> str:
    """The same URL with its scheme downgraded to plaintext http: the SigV4 signature covers host,
    path and query, not the scheme, so this is the exact plaintext twin of the https request."""
    parts = urlsplit(url)
    assert parts.scheme == "https", f"expected an https URL to downgrade, got {url.split('?')[0]!r}"
    return parts._replace(scheme="http").geturl()


def _http(method: str, url: str) -> tuple:
    """Raw HTTP request; returns (status, body bytes). A 4xx/5xx is an answer, not an exception."""
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _xml_code(body: bytes) -> str | None:
    """The <Code> of an S3 XML error body, or None when the body is not one."""
    try:
        node = ET.fromstring(body).find("Code")
    except ET.ParseError:
        return None
    return node.text if node is not None else None


def _signed(fn, *, timeout_s=240, interval_s=3):
    """("OK", result) or (code, message) for a call signed with a fresh key.

    Only InvalidAccessKeyId, which S3 answers until the new key replicates, is retried.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response["Error"]
        if err["Code"] != "InvalidAccessKeyId":
            return err["Code"], err.get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(f"the minted access key was still unknown to S3 after {timeout_s}s")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
