"""oac-lambda-url-origin-post-without-payload-hash-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import urllib.parse
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oac-lambda-url-origin-post-without-payload-hash-rejected"
GROUP = "origin-access"
SERVICES = ["cloudfront", "lambda"]

#: AWS-owned managed cache policy "CachingDisabled": every viewer request reaches the origin.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_ORIGIN_REQUEST_POLICY = "Managed-AllViewerExceptHostHeader"
_TAG = {"Key": "sim2real", "Value": "cloudfront-lambda-payload-hash"}
_SIGNATURE_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. Check your "
    "AWS Secret Access Key and signing method. Consult the service documentation for details."
)

#: The function answers with the method it saw and a digest of the body it received.
_HANDLER = '''\
import base64
import hashlib
import json
import os


def handler(event, context):
    raw = event.get("body") or ""
    data = base64.b64decode(raw) if event.get("isBase64Encoded") else raw.encode()
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "token": os.environ["RUN_TOKEN"],
            "method": event["requestContext"]["http"]["method"],
            "body_sha256": hashlib.sha256(data).hexdigest(),
            "via_cloudfront": "x-amz-cf-id" in event["headers"],
        }),
    }
'''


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


def _until(ctx, probe, done, *, budget_s: float, what: str):
    """Poll ``probe`` until ``done(value)``, backing off from 2 s; raise when the budget ends."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}; last {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _deployed_etag(ctx, cf, dist_id: str) -> str:
    got = _until(ctx, lambda: cf.get_distribution(Id=dist_id),
                 lambda r: r["Distribution"]["Status"] == "Deployed",
                 budget_s=1200.0, what=f"distribution {dist_id} to deploy")
    return got["ETag"]


def _remove_distribution(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for that to deploy, then delete it."""
    current = cf.get_distribution_config(Id=dist_id)
    config, etag = current["DistributionConfig"], current["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
    cf.delete_distribution(Id=dist_id, IfMatch=_deployed_etag(ctx, cf, dist_id))


def _managed_origin_request_policy(cf, name: str) -> str:
    marker = None
    while True:
        args = {"Type": "managed"}
        if marker:
            args["Marker"] = marker
        page = cf.list_origin_request_policies(**args)["OriginRequestPolicyList"]
        for item in page.get("Items", []):
            policy = item["OriginRequestPolicy"]
            if policy["OriginRequestPolicyConfig"]["Name"] == name:
                return policy["Id"]
        marker = page.get("NextMarker")
        if not marker:
            raise AssertionError(f"managed origin request policy {name!r} is not listed")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
    return buf.getvalue()


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Behind an OAC-signed function URL origin, a POST without x-amz-content-sha256 is answered
    403 InvalidSignatureException (Lambda takes no unsigned payload); the same POST with the
    body's SHA-256 in that header is served and the function sees that exact body.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-lambda.html
    """
    cf = ctx.client("cloudfront")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    token = ctx.unique_name("tok-")

    role = ctx.unique_name("sim2real-xsvc-cfpost-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN {role_arn!r} is not this account's role {role!r}"
    )

    fn = ctx.unique_name("sim2real-xsvc-cfpost-fn-")
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10,
                Environment={"Variables": {"RUN_TOKEN": token}},
                Tags={_TAG["Key"]: _TAG["Value"]},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert created["FunctionName"] == fn, f"created function name {created['FunctionName']!r}"
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s == "Active", budget_s=180.0, what="the function to become Active")

    url = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    origin_host = urllib.parse.urlparse(url).hostname
    assert origin_host, f"function URL {url!r} has no host"

    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-cfpost-oac-"),
        "Description": "sim2real function URL origin",
        "OriginAccessControlOriginType": "lambda",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_access_control(
            Id=oac, IfMatch=cf.get_origin_access_control(Id=oac)["ETag"]),
        "NoSuchOriginAccessControl"))
    assert re.fullmatch(r"E[A-Z0-9]+", oac), f"origin access control id {oac!r}"

    all_methods = ["GET", "HEAD", "OPTIONS", "PUT", "PATCH", "POST", "DELETE"]
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cfpost-"),
            "Comment": "sim2real payload hash through OAC",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "fnurl",
                "DomainName": origin_host,
                "OriginAccessControlId": oac,
                "CustomOriginConfig": {
                    "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                    "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                },
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "fnurl",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": _CACHING_DISABLED,
                "OriginRequestPolicyId": _managed_origin_request_policy(cf, _ORIGIN_REQUEST_POLICY),
                "AllowedMethods": {
                    "Quantity": len(all_methods), "Items": all_methods,
                    "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
                },
            },
        },
        "Tags": {"Items": [_TAG]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda: _remove_distribution(ctx, cf, dist_id))
    assert re.fullmatch(r"E[A-Z0-9]+", dist_id), f"distribution id {dist_id!r}"
    assert re.fullmatch(rf"arn:[^:]+:cloudfront::{ctx.account}:distribution/{dist_id}",
                        dist["ARN"]), f"distribution ARN {dist['ARN']!r}"
    edge_label = dist["DomainName"].split(".", 1)[0]
    assert re.fullmatch(r"d[a-z0-9]+", edge_label), (
        f"distribution domain name {dist['DomainName']!r} does not lead with its d-label"
    )

    for sid, action, extra in (
        ("cf-oac-url", "lambda:InvokeFunctionUrl", {"FunctionUrlAuthType": "AWS_IAM"}),
        ("cf-oac-invoke", "lambda:InvokeFunction", {}),
    ):
        lam.add_permission(FunctionName=fn, StatementId=sid, Action=action,
                           Principal="cloudfront.amazonaws.com", SourceArn=dist["ARN"], **extra)

    _deployed_etag(ctx, cf, dist_id)
    base = ctx.endpoint_url(dist["DomainName"])
    http = requests.Session()

    def call(method: str, body: bytes | None = None, headers: dict | None = None):
        try:
            return http.request(method, f"{base}/submit", data=body, headers=headers or {},
                                timeout=30, verify=ctx.http_verify)
        except requests.ConnectionError as exc:  # edge name still propagating
            return exc

    got = _until(ctx, lambda: call("GET"),
                 lambda r: isinstance(r, requests.Response) and r.status_code == 200,
                 budget_s=300.0, what="a GET through the distribution to reach the function")
    assert got.json()["token"] == token, f"GET answered {got.text[:300]!r}"

    body = json.dumps({"order": token, "qty": 3}).encode()
    digest = hashlib.sha256(body).hexdigest()
    hashed = {"content-type": "application/json", "x-amz-content-sha256": digest}

    signed = call("POST", body, hashed)
    assert isinstance(signed, requests.Response), f"POST with the hash failed: {signed!r}"
    assert signed.status_code == 200, (
        f"POST carrying the body's SHA-256: expected 200, got {signed.status_code} "
        f"{signed.text[:300]!r}"
    )
    echoed = signed.json()
    assert (echoed["token"], echoed["method"], echoed["body_sha256"], echoed["via_cloudfront"]) == (
        token, "POST", digest, True), f"POST with the hash reached the function as {echoed!r}"

    refused = call("POST", body, {"content-type": "application/json"})
    assert isinstance(refused, requests.Response), f"POST without the hash failed: {refused!r}"
    got = (refused.status_code, refused.headers.get("x-amzn-ErrorType"), refused.json())
    assert got == (403, "InvalidSignatureException", {"message": _SIGNATURE_MISMATCH}), (
        f"POST without x-amz-content-sha256: expected 403 InvalidSignatureException, got {got!r}"
    )

    again = call("POST", body, hashed)
    assert isinstance(again, requests.Response), f"POST with the hash restored failed: {again!r}"
    assert again.status_code == 200 and again.json()["body_sha256"] == digest, (
        f"the identical POST with the hash restored: expected 200 echoing {digest!r}, got "
        f"{again.status_code} {again.text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
