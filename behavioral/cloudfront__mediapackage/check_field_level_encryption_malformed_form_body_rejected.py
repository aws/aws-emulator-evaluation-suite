"""field-level-encryption-malformed-form-body-rejected."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "field-level-encryption-malformed-form-body-rejected"
GROUP = "field-level-encryption"
SERVICES = ["cloudfront", "mediapackage"]

# A documentation range: no real viewer or CloudFront edge is ever admitted to the origin.
_ORIGIN_ALLOWLIST = ["192.0.2.0/24"]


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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _wait(read, done, what: str, budget_s: float, interval_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _post(ctx, url: str, form: str):
    """(status, lowercased headers, body) of one form POST; None when nothing answers."""
    parts = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(parts.netloc, timeout=20,
                                       context=_ssl_context(ctx.http_verify))
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    try:
        conn.request("POST", target, body=form.encode(), headers={
            "User-Agent": "sim2real-check",
            "Content-Type": "application/x-www-form-urlencoded",
        })
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _origin_host(ctx, mp) -> tuple[str, str]:
    """An HLS origin endpoint owned by this run, open only to a documentation range."""
    channel = ctx.unique_name("sim2real-xsvc-mpch-")
    mp.create_channel(Id=channel, Description="sim2real", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(Id=channel), "NotFoundException"))
    endpoint = ctx.unique_name("sim2real-xsvc-mpep-")
    made = mp.create_origin_endpoint(
        ChannelId=channel, Id=endpoint, HlsPackage={}, Whitelist=_ORIGIN_ALLOWLIST,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(Id=endpoint),
                             "NotFoundException"))
    url = urllib.parse.urlsplit(made["Url"])
    assert url.scheme == "https" and url.hostname and url.path, (
        f"origin endpoint Url is not an https URL with a path: {made['Url']!r}"
    )
    return url.hostname, url.path


def _encryption_config(ctx, cf) -> str:
    """A public key, a profile encrypting field ``card`` and a config mapping form bodies to it."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    pk = cf.create_public_key(PublicKeyConfig={
        "CallerReference": ctx.unique_name("sim2real-xsvc-pk-"),
        "Name": ctx.unique_name("sim2real-xsvc-flekey-"), "EncodedKey": pem, "Comment": "sim2real",
    })
    pk_id = pk["PublicKey"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_public_key(Id=pk_id, IfMatch=cf.get_public_key(Id=pk_id)["ETag"]),
        "NoSuchPublicKey",
    ))
    profile = cf.create_field_level_encryption_profile(FieldLevelEncryptionProfileConfig={
        "Name": ctx.unique_name("sim2real-xsvc-fleprof-"),
        "CallerReference": ctx.unique_name("sim2real-xsvc-pr-"),
        "Comment": "sim2real",
        "EncryptionEntities": {"Quantity": 1, "Items": [{
            "PublicKeyId": pk_id, "ProviderId": "sim2real-provider",
            "FieldPatterns": {"Quantity": 1, "Items": ["card"]},
        }]},
    })
    profile_id = profile["FieldLevelEncryptionProfile"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_field_level_encryption_profile(
            Id=profile_id,
            IfMatch=cf.get_field_level_encryption_profile(Id=profile_id)["ETag"]),
        "NoSuchFieldLevelEncryptionProfile",
    ))
    config = cf.create_field_level_encryption_config(FieldLevelEncryptionConfig={
        "CallerReference": ctx.unique_name("sim2real-xsvc-fc-"),
        "Comment": "sim2real",
        "ContentTypeProfileConfig": {
            "ForwardWhenContentTypeIsUnknown": True,
            "ContentTypeProfiles": {"Quantity": 1, "Items": [{
                "Format": "URLEncoded", "ProfileId": profile_id,
                "ContentType": "application/x-www-form-urlencoded",
            }]},
        },
    })
    config_id = config["FieldLevelEncryption"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_field_level_encryption_config(
            Id=config_id, IfMatch=cf.get_field_level_encryption(Id=config_id)["ETag"]),
        "NoSuchFieldLevelEncryptionConfig",
    ))
    return config_id


def _distribution(ctx, cf, origin_host: str, fle_id: str) -> dict:
    methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    config = {
        "CallerReference": ctx.unique_name("sim2real-xsvc-ref-"),
        "Comment": "sim2real",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "packager",
            "DomainName": origin_host,
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "packager",
            "ViewerProtocolPolicy": "https-only",
            "FieldLevelEncryptionId": fle_id,
            "AllowedMethods": {
                "Quantity": len(methods), "Items": methods,
                "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
            },
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
        },
    }
    made = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_distribution(cf, dist_id), "NoSuchDistribution"))
    return made


def _delete_distribution(cf, dist_id: str) -> None:
    """Disable, let the change deploy, delete, then read the distribution gone."""
    current = cf.get_distribution_config(Id=dist_id)
    config = current["DistributionConfig"]
    etag = current["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    # poll-interval: a distribution deploys for minutes; a 15 s read keeps the call count low.
    _wait(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", "disabled distribution Deployed", 1500, 15)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    def _gone() -> bool:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _wait(_gone, bool, "distribution deletion", 120, 2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """With field-level encryption on form bodies, a POST whose form body is malformed is refused
    400 at the edge, while a well-formed form POST to the same path is passed to the origin.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/field-level-encryption.html
    """
    cf = ctx.client("cloudfront")
    origin_host, path = _origin_host(ctx, ctx.client("mediapackage"))
    dist = _distribution(ctx, cf, origin_host, _encryption_config(ctx, cf))
    dist_id, url = dist["Id"], ctx.endpoint_url(dist["DomainName"]) + path

    # poll-interval: a distribution deploys for minutes; a 15 s read keeps the call count low.
    _wait(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", "distribution Deployed", 1500, 15)

    good = _wait(lambda: _post(ctx, url, "card=4111111111111111&name=sim2real"),
                 lambda r: r is not None and "x-amz-cf-id" in r[1],
                 "an answer to the well-formed form POST", 300, 2)
    assert good[1].get("server") != "CloudFront", (
        f"the well-formed form POST answered {good[0]!r} from server {good[1].get('server')!r}: "
        f"it never reached the origin ({good[2][:200]!r})"
    )
    bad = _wait(lambda: _post(ctx, url, "card=%ZZ11&name=sim2real"), lambda r: r is not None,
                "an answer to the malformed form POST", 120, 2)
    status, headers, text = bad
    assert (status, headers.get("server")) == (400, "CloudFront"), (
        f"the malformed form POST answered {status!r} from server {headers.get('server')!r}, "
        f"expected 400 from the edge ({text[:300]!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
