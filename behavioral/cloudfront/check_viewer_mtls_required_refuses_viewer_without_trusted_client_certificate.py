"""viewer-mtls-required-refuses-viewer-without-trusted-client-certificate."""
from __future__ import annotations

import datetime
import http.client
import json
import os
import re
import ssl
import tempfile
import time

import requests
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "viewer-mtls-required-refuses-viewer-without-trusted-client-certificate"
GROUP = "mtls"
SERVICES = ["cloudfront"]

#: Ceiling for a distribution to reach Deployed, in create and in teardown; a bound, not a claim.
DEPLOY_DEADLINE_S = 900
NO_CACHE_POLICY_NAME = "Managed-CachingDisabled"
BUNDLE_KEY = "trust/ca-bundle.pem"
OBJECT_KEY = "pages/member.txt"
OBJECT_BODY = b"served only to viewers holding a trusted client certificate\n"


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A distribution in required viewer mTLS mode serves a viewer whose client certificate chains
    to its trust store's CA bundle, and closes the connection of a viewer presenting no
    certificate or one issued by a CA outside the bundle without sending any HTTP response.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/enable-mtls-distributions.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    trusted_ca, trusted_key = _ca("Trusted Viewer CA")
    foreign_ca, foreign_key = _ca("Unlisted Viewer CA")
    workdir = tempfile.TemporaryDirectory()
    ctx.on_cleanup(workdir.cleanup)
    good = _client_pair(workdir.name, "good", trusted_ca, trusted_key)
    stranger = _client_pair(workdir.name, "stranger", foreign_ca, foreign_key)

    bucket = _origin_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=BUNDLE_KEY,
                  Body=trusted_ca.public_bytes(serialization.Encoding.PEM))
    s3.put_object(Bucket=bucket, Key=OBJECT_KEY, Body=OBJECT_BODY, ContentType="text/plain")
    _put_bucket_policy(ctx, s3, bucket, None)
    store_id = _trust_store(ctx, cf, bucket)
    no_cache_id = _managed_cache_policy_id(cf, NO_CACHE_POLICY_NAME)
    oac_id = _origin_access_control(ctx, cf)
    dist = _distribution(ctx, cf, bucket, oac_id, no_cache_id, store_id)
    mtls = cf.get_distribution_config(Id=dist["Id"])["DistributionConfig"]["ViewerMtlsConfig"]
    assert (mtls["Mode"], mtls["TrustStoreConfig"]["TrustStoreId"]) == ("required", store_id), (
        f"the stored ViewerMtlsConfig is {mtls!r}"
    )
    _put_bucket_policy(ctx, s3, bucket, dist["ARN"])
    _poll_deployed(cf, dist["Id"], _budget(ctx, DEPLOY_DEADLINE_S))

    url, route = ctx.endpoint_route(f"{dist['DomainName']}/{OBJECT_KEY}")
    served = _poll_served(ctx, url, route, good)
    assert served.content == OBJECT_BODY, f"trusted viewer got body {served.content[:200]!r}"

    bare = _attempt(ctx, url, route, None)
    assert bare == "closed-without-response", f"a viewer with no client certificate got {bare!r}"
    untrusted = _attempt(ctx, url, route, stranger)
    assert untrusted == "closed-without-response", (
        f"a viewer with an unlisted CA's certificate got {untrusted!r}"
    )

    again = _attempt(ctx, url, route, good)
    assert again == (200, OBJECT_BODY), f"the trusted viewer, after the refusals, got {again!r}"


def _ca(common_name: str):
    """A self-signed RSA CA certificate and its key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Viewers")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return cert, key


def _client_pair(folder: str, label: str, ca_cert, ca_key) -> tuple[str, str]:
    """A client-auth leaf issued by ``ca_cert``, written as PEM files; returns (cert, key) paths."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"viewer-{label}")]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    cert_path = os.path.join(folder, f"{label}.crt")
    key_path = os.path.join(folder, f"{label}.key")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    return cert_path, key_path


def _attempt(ctx, url: str, route: dict, cert):
    """One GET: ``(status, body)``, ``"tls-alert"``, ``"closed-without-response"`` (the peer ended
    the connection after the request, sending no status line), or a description of any other
    failure: a timeout, a reset or a failed connect is not a refusal."""
    try:
        resp = requests.get(url, headers=route, cert=cert, timeout=60, verify=ctx.http_verify)
    except requests.exceptions.SSLError:
        return "tls-alert"
    except requests.exceptions.Timeout as exc:
        return f"unanswered: {exc!r}"[:300]
    except requests.exceptions.ConnectionError as exc:
        causes = _causes(exc)
        if any(isinstance(c, ssl.SSLError) for c in causes):
            return "tls-alert"
        if any(isinstance(c, http.client.RemoteDisconnected) for c in causes):
            return "closed-without-response"
        return f"other connection failure: {exc!r}"[:300]
    return resp.status_code, resp.content


def _causes(exc: BaseException) -> list:
    """Every exception linked to ``exc`` through causes, contexts, ``reason`` and arguments."""
    found, pending = [], [exc]
    while pending:
        cur = pending.pop()
        if cur is None or any(cur is f for f in found):
            continue
        found.append(cur)
        pending += [cur.__cause__, cur.__context__, getattr(cur, "reason", None)]
        pending += [a for a in cur.args if isinstance(a, BaseException)]
    return found


def _origin_bucket(ctx, s3) -> str:
    """A private bucket, all public access blocked, emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-viewer-mtls-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put_bucket_policy(ctx, s3, bucket: str, dist_arn) -> None:
    """CloudFront in this account may read the CA bundle; once known, the distribution its pages."""
    statements = [{
        "Sid": "TrustStoreBundle",
        "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject",
        "Resource": f"arn:{_partition(ctx)}:s3:::{bucket}/{BUNDLE_KEY}",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]
    if dist_arn:
        statements.append({
            "Sid": "DistributionPages",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:{_partition(ctx)}:s3:::{bucket}/pages/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}},
        })
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))


def _partition(ctx) -> str:
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _trust_store(ctx, cf, bucket: str) -> str:
    """A trust store built from the bucket's CA bundle, polled to active; deleted at cleanup."""
    store = cf.create_trust_store(
        Name=ctx.unique_name("sim2real-viewer-mtls-"),
        CaCertificatesBundleSource={"CaCertificatesBundleS3Location": {
            "Bucket": bucket, "Key": BUNDLE_KEY, "Region": ctx.region}},
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["TrustStore"]
    store_id = store["Id"]

    def drop() -> None:
        try:
            etag = cf.get_trust_store(Identifier=store_id)["ETag"]
            cf.delete_trust_store(Id=store_id, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(drop)
    assert re.fullmatch(r"[A-Za-z0-9_-]{6,}", store_id), f"trust store id shape: {store_id!r}"
    deadline = time.monotonic() + _budget(ctx, 300.0)
    pause = 2.0
    while True:
        got = cf.get_trust_store(Identifier=store_id)["TrustStore"]
        if got["Status"] == "active":
            assert got["NumberOfCaCertificates"] == 1, (
                f"the bundle holds one CA, the store counts {got['NumberOfCaCertificates']!r}"
            )
            return store_id
        if got["Status"] == "failed" or time.monotonic() > deadline:
            raise AssertionError(f"trust store ended {got['Status']!r}, not active: {got!r}"[:300])
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _managed_cache_policy_id(cf, name: str) -> str:
    """The id of the AWS-managed cache policy named ``name``, found by paging the managed list."""
    marker = None
    while True:
        page = cf.list_cache_policies(Type="managed", **({"Marker": marker} if marker else {}))
        page = page["CachePolicyList"]
        for item in page.get("Items") or []:
            if item["CachePolicy"]["CachePolicyConfig"]["Name"] == name:
                return item["CachePolicy"]["Id"]
        marker = page.get("NextMarker")
        if not marker:
            raise AssertionError(f"managed cache policy {name!r} is not listed")


def _origin_access_control(ctx, cf) -> str:
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-viewer-mtls-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def drop() -> None:
        try:
            etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
            cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(drop)
    assert re.fullmatch(r"E[A-Z0-9]{8,}", oac_id), f"origin access control id shape: {oac_id!r}"
    return oac_id


def _distribution(ctx, cf, bucket: str, oac_id: str, cache_policy_id: str, store_id: str) -> dict:
    """An HTTPS-only, HTTP/2 distribution requiring viewer mTLS; retired at cleanup."""
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-viewer-mtls-"),
            "Comment": "viewer mtls required",
            "Enabled": True,
            "HttpVersion": "http2",
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "private-bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "OriginAccessControlId": oac_id,
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "private-bucket",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": cache_policy_id,
            },
            "ViewerMtlsConfig": {"Mode": "required",
                                 "TrustStoreConfig": {"TrustStoreId": store_id}},
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda dist_id=dist["Id"]: _retire(ctx, cf, dist_id))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist["Id"]), f"distribution id shape: {dist['Id']!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:distribution/{dist['Id']}",
                        dist["ARN"]), f"distribution ARN shape: {dist['ARN']!r}"
    return dist


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by the check's time left, never below a floor."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - 20.0))


def _poll_deployed(cf, dist_id: str, budget_s: float) -> str:
    """Read GetDistribution until Status is Deployed; return that read's ETag."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = cf.get_distribution(Id=dist_id)
        status = got["Distribution"]["Status"]
        if status == "Deployed":
            return got["ETag"]
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {status!r} at its deploy deadline")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _poll_served(ctx, url: str, route: dict, cert, *, ceiling_s: float = 300.0):
    """GET with ``cert`` until the edge answers 200, while the new domain propagates."""
    deadline = time.monotonic() + _budget(ctx, ceiling_s)
    pause = 2.0
    while True:
        try:
            last = requests.get(url, headers=route, cert=cert, timeout=20, verify=ctx.http_verify)
            if last.status_code == 200:
                return last
            seen = (last.status_code, last.text[:200])
        except requests.RequestException as exc:
            seen = repr(exc)
        if time.monotonic() > deadline:
            raise AssertionError(f"the trusted viewer never got 200; last {seen!r}"[:300])
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _retire(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for it to deploy, delete it and read it gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
    etag = _poll_deployed(cf, dist_id, _budget(ctx, DEPLOY_DEADLINE_S))
    cf.delete_distribution(Id=dist_id, IfMatch=etag)
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    raise AssertionError("the distribution still reads after DeleteDistribution")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
