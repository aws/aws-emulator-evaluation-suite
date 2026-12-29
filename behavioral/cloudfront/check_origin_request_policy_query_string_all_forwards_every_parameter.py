"""origin-request-policy-query-string-all-forwards-every-parameter."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile

import requests
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from behavioral_harness import tags

CHECK = "origin-request-policy-query-string-all-forwards-every-parameter"
GROUP = "origin-request-policy"
SERVICES = ["cloudfront"]

_TAGS = [{"Key": "sim2real", "Value": "cf-orp-qs-all"}]

_ECHO = '''
import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "path": event.get("rawPath", ""),
            "query": event.get("rawQueryString", ""),
        }),
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = cap if left is None else left
    return max(5.0, min(cap, left - 30.0))


def _wait_for(ctx, read, done, *, cap_s: float, every_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        # poll-interval: distribution and function state change over minutes; fewer reads
        time.sleep(every_s)


def _drop_versioned(get, delete, ident: str, missing: str) -> None:
    """Delete a CloudFront resource by the ETag a fresh read returns."""
    try:
        etag = get(Id=ident)["ETag"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return
        raise
    delete(Id=ident, IfMatch=etag)


def _deployed(ctx, cf, dist_id: str) -> None:
    _wait_for(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
              lambda s: s == "Deployed", cap_s=900.0, every_s=10.0,
              what=f"distribution {dist_id} to reach Deployed")


def _retire(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for that to deploy, delete it and read it gone."""
    try:
        current = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config = current["DistributionConfig"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=current["ETag"], DistributionConfig=config)
    _deployed(ctx, cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=cf.get_distribution(Id=dist_id)["ETag"])

    def gone() -> bool:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _wait_for(ctx, gone, bool, cap_s=120.0, every_s=2.0,
              what=f"distribution {dist_id} to read as deleted")


def _b64_cf(raw: bytes) -> str:
    return base64.b64encode(raw).decode().replace("+", "-").replace("=", "_").replace("/", "~")


def _echo_origin(ctx, cf, prefix: str) -> dict:
    """A function URL behind AWS_IAM that answers with the path and raw query string it got."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name(f"{prefix}role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=_TAGS,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("echo.py", _ECHO)
    name = ctx.unique_name(f"{prefix}fn-")

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="echo.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=5, MemorySize=128,
                Tags={t["Key"]: t["Value"] for t in _TAGS})
        except ClientError as exc:
            # A new execution role is refused this way until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            return None

    for attempt in range(10):
        if create() is not None:
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    else:
        raise AssertionError(f"CreateFunction kept refusing the new role {role}")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", cap_s=180.0, every_s=2.0, what=f"function {name} Active")

    url = lam.create_function_url_config(FunctionName=name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=name),
                             "ResourceNotFoundException"))
    host = urllib.parse.urlparse(url).hostname or ""
    assert host and url.startswith("https://"), f"function URL has no https host: {url!r}"

    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name(f"{prefix}oac-"), "Description": "sim2real echo origin",
        "OriginAccessControlOriginType": "lambda", "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _drop_versioned(cf.get_origin_access_control,
                                           cf.delete_origin_access_control, oac,
                                           "NoSuchOriginAccessControl"))
    return {"function": name, "host": host, "oac": oac}


def _signer(ctx, cf, prefix: str) -> dict:
    """A key group of one new public key; the viewer proves itself with signed cookies."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    pk = cf.create_public_key(PublicKeyConfig={
        "CallerReference": ctx.unique_name(f"{prefix}pk-"), "Name": ctx.unique_name(f"{prefix}pk-"),
        "EncodedKey": pem, "Comment": "sim2real viewer key"})["PublicKey"]["Id"]
    ctx.on_cleanup(lambda: _drop_versioned(cf.get_public_key, cf.delete_public_key, pk,
                                           "NoSuchPublicKey"))
    kg = cf.create_key_group(KeyGroupConfig={
        "Name": ctx.unique_name(f"{prefix}kg-"), "Items": [pk],
        "Comment": "sim2real viewer keys"})["KeyGroup"]["Id"]
    ctx.on_cleanup(lambda: _drop_versioned(cf.get_key_group, cf.delete_key_group, kg,
                                           "NoSuchResource"))
    return {"key": key, "public_key": pk, "key_group": kg}


def _cookies(ctx, signer: dict, domain: str) -> dict:
    policy = json.dumps({"Statement": [{
        "Resource": ctx.endpoint_url(domain) + "/*",
        "Condition": {"DateLessThan": {"AWS:EpochTime": int(time.time()) + 3600}},
    }]}, separators=(",", ":")).encode()
    signature = signer["key"].sign(policy, padding.PKCS1v15(), hashes.SHA1())
    return {"CloudFront-Policy": _b64_cf(policy), "CloudFront-Signature": _b64_cf(signature),
            "CloudFront-Key-Pair-Id": signer["public_key"]}


def _fetch(ctx, session, domain: str, path_and_query: str, cookies: dict):
    url = ctx.endpoint_url(domain) + path_and_query
    try:
        return session.get(url, cookies=cookies, timeout=20, verify=ctx.http_verify)
    except requests.RequestException:
        # The new name may not resolve or serve yet while the edge takes the configuration.
        return None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With QueryStringBehavior all, the origin receives every viewer query parameter verbatim,
    repeats, empty values and order kept, while a behavior with no origin request policy and a
    cache key without query strings sends the origin none.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/controlling-origin-requests.html
    """
    try:
        _scenario(ctx)
    finally:
        # Disabling and deleting a distribution takes minutes, longer than the teardown budget
        # after the check, so the teardowns run inside the check's own budget.
        ctx.run_cleanups()


def _scenario(ctx) -> None:
    cf = ctx.client("cloudfront")
    lam = ctx.client("lambda")
    prefix = "sim2real-cfqsall-"
    origin = _echo_origin(ctx, cf, prefix)
    signer = _signer(ctx, cf, prefix)

    no_cache = cf.create_cache_policy(CachePolicyConfig={
        "Name": ctx.unique_name(f"{prefix}cp-"), "Comment": "sim2real no caching",
        "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
        "ParametersInCacheKeyAndForwardedToOrigin": {
            "EnableAcceptEncodingGzip": False, "EnableAcceptEncodingBrotli": False,
            "HeadersConfig": {"HeaderBehavior": "none"},
            "CookiesConfig": {"CookieBehavior": "none"},
            "QueryStringsConfig": {"QueryStringBehavior": "none"},
        }})["CachePolicy"]["Id"]
    ctx.on_cleanup(lambda: _drop_versioned(cf.get_cache_policy, cf.delete_cache_policy,
                                           no_cache, "NoSuchCachePolicy"))
    forward_all = cf.create_origin_request_policy(OriginRequestPolicyConfig={
        "Name": ctx.unique_name(f"{prefix}orp-"), "Comment": "sim2real every query string",
        "HeadersConfig": {"HeaderBehavior": "none"},
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": {"QueryStringBehavior": "all"},
    })["OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda: _drop_versioned(cf.get_origin_request_policy,
                                           cf.delete_origin_request_policy, forward_all,
                                           "NoSuchOriginRequestPolicy"))
    read_back = cf.get_origin_request_policy_config(Id=forward_all)["OriginRequestPolicyConfig"]
    assert read_back["QueryStringsConfig"] == {"QueryStringBehavior": "all"}, (
        f"the stored policy holds {read_back['QueryStringsConfig']!r}")

    def behavior(pattern, orp):
        out = {"TargetOriginId": "echo", "ViewerProtocolPolicy": "https-only",
               "CachePolicyId": no_cache, "Compress": False,
               "TrustedKeyGroups": {"Enabled": True, "Quantity": 1,
                                    "Items": [signer["key_group"]]}}
        if pattern:
            out["PathPattern"] = pattern
        if orp:
            out["OriginRequestPolicyId"] = orp
        return out

    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={"Tags": {"Items": _TAGS},
        "DistributionConfig": {
            "CallerReference": ctx.unique_name(f"{prefix}ref-"),
            "Comment": "sim2real query string forwarding", "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "echo", "DomainName": origin["host"],
                "OriginAccessControlId": origin["oac"],
                "CustomOriginConfig": {
                    "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                    "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}}}]},
            "DefaultCacheBehavior": behavior(None, None),
            "CacheBehaviors": {"Quantity": 1, "Items": [behavior("/fwd/*", forward_all)]},
        }})["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda: _retire(ctx, cf, dist_id))
    domain = dist["DomainName"]
    assert re.fullmatch(r"[A-Z0-9]{8,32}", dist_id) and re.fullmatch(r"[a-z0-9][a-z0-9.-]+", domain), (
        f"distribution id {dist_id!r} or domain {domain!r} is not of the documented form")

    for sid, action, extra in (
            ("sim2real-cf-url", "lambda:InvokeFunctionUrl", {"FunctionUrlAuthType": "AWS_IAM"}),
            ("sim2real-cf-invoke", "lambda:InvokeFunction", {})):
        lam.add_permission(FunctionName=origin["function"], StatementId=sid, Action=action,
                           Principal="cloudfront.amazonaws.com", SourceArn=dist["ARN"], **extra)
    _deployed(ctx, cf, dist_id)

    session = requests.Session()
    cookies = _cookies(ctx, signer, domain)
    token = ctx.unique_name("q").replace("-", "")
    sent = f"beta={token}&alpha=1&alpha=3&empty=&Gamma=Mixed"
    first = _wait_for(ctx, lambda: _fetch(ctx, session, domain, f"/fwd/item?{sent}", cookies),
                      lambda r: r is not None and r.status_code == 200, cap_s=300.0,
                      every_s=5.0, what="the edge to serve the forwarding behavior")
    seen = first.json()
    assert seen == {"path": "/fwd/item", "query": sent}, (
        f"origin saw {seen!r}; expected path /fwd/item and query {sent!r}")

    second = _fetch(ctx, session, domain, f"/fwd/other?solo={token}", cookies)
    assert second is not None and second.status_code == 200, (
        f"a second forwarded request answered {getattr(second, 'status_code', None)!r}")
    assert second.json() == {"path": "/fwd/other", "query": f"solo={token}"}, (
        f"origin saw {second.json()!r} for the single-parameter request")

    unsigned = _fetch(ctx, requests.Session(), domain, f"/fwd/item?{sent}", {})
    assert unsigned is not None, "a request without signed cookies got no answer"
    refusal = ET.fromstring(unsigned.text)
    got = (unsigned.status_code, refusal.findtext("Code"), refusal.findtext("Message"))
    assert got == (403, "MissingKey", "Missing Key-Pair-Id query parameter or cookie value"), (
        f"a request without signed cookies answered {got!r}")

    plain = _fetch(ctx, session, domain, f"/plain/item?{sent}", cookies)
    assert plain is not None and plain.status_code == 200, (
        f"the default behavior answered {getattr(plain, 'status_code', None)!r}")
    assert plain.json() == {"path": "/plain/item", "query": ""}, (
        f"with no origin request policy the origin still saw {plain.json()!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
