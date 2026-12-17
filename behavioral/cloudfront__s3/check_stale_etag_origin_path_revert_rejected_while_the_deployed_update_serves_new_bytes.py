"""stale-etag-origin-path-revert-rejected-while-the-deployed-update-serves-new-bytes."""
from __future__ import annotations

import copy
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stale-etag-origin-path-revert-rejected-while-the-deployed-update-serves-new-bytes"
GROUP = "deployment"
SERVICES = ["cloudfront", "s3"]

# AWS-managed "CachingDisabled" cache policy: each viewer request goes to the origin, so the
# bytes served name the origin path the live configuration uses.
_NO_CACHE_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_ORIGIN_ID = "prefixed-bucket"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what, budget_s):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _deployed(cf, dist_id, budget_s=1200.0):
    return _until(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
                  lambda s: s == "Deployed", f"distribution {dist_id} Deployed", budget_s)


def _retire_distribution(cf, dist_id):
    """Disable, wait for the disabled config to deploy, then delete."""
    try:
        current = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config = current["DistributionConfig"]
    etag = current["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    _deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _retire_oac(cf, oac_id):
    """Delete the origin access control once no distribution still holds it."""
    for attempt in range(10):
        try:
            etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
            cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchOriginAccessControl":
                return
            if code != "OriginAccessControlInUse" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _retire_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _edge_serves(url, headers, verify, body, what):
    """GET the edge until it answers 200 with exactly ``body``."""
    def fetch():
        try:
            resp = requests.get(url, headers=headers, verify=verify, timeout=15)
        except requests.RequestException as exc:
            return f"transport error {exc!r}"
        return (resp.status_code, resp.content)

    return _until(fetch, lambda got: got == (200, body), what, 300.0)


def _with_origin_path(config, path):
    revised = copy.deepcopy(config)
    revised["Origins"]["Items"][0]["OriginPath"] = path
    return revised


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An origin-path update reaches Deployed and the edge then serves the new S3 prefix, while a
    revert sent with the superseded ETag is refused PreconditionFailed and changes nothing.
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-oprev-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _retire_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    first_bytes = f"first prefix {bucket}\n".encode()
    second_bytes = f"second prefix {bucket}\n".encode()
    s3.put_object(Bucket=bucket, Key="first/page.txt", Body=first_bytes, ContentType="text/plain")
    s3.put_object(Bucket=bucket, Key="second/page.txt", Body=second_bytes, ContentType="text/plain")

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-oprev-oac-"),
        "Description": "sim2real origin path revert",
        "SigningProtocol": "sigv4", "SigningBehavior": "always",
        "OriginAccessControlOriginType": "s3",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _retire_oac(cf, oac_id))

    created = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-xsvc-oprev-ref-"),
            "Comment": "sim2real origin path revert",
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "Origins": {"Quantity": 1, "Items": [{
                "Id": _ORIGIN_ID,
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "OriginPath": "/first",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
                "OriginAccessControlId": oac_id,
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": _ORIGIN_ID,
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": _NO_CACHE_POLICY,
            },
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id, dist_arn, dist_domain = created["Id"], created["ARN"], created["DomainName"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist_id))

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}},
        }],
    }))

    _deployed(cf, dist_id)
    base, headers = ctx.endpoint_route(dist_domain)
    page = f"{base}/page.txt"
    _edge_serves(page, headers, ctx.http_verify, first_bytes, "the edge serving the /first object")

    before = cf.get_distribution_config(Id=dist_id)
    superseded = before["ETag"]
    updated = cf.update_distribution(
        Id=dist_id, IfMatch=superseded,
        DistributionConfig=_with_origin_path(before["DistributionConfig"], "/second"),
    )
    current = updated["ETag"]
    assert current != superseded, f"the update kept ETag {superseded!r}; it must issue a new one"
    assert updated["Distribution"]["Status"] in ("InProgress", "Deployed"), (
        f"UpdateDistribution reported status {updated['Distribution']['Status']!r}"
    )

    revert = _with_origin_path(before["DistributionConfig"], "/first")
    got = _refusal(lambda: cf.update_distribution(
        Id=dist_id, IfMatch=superseded, DistributionConfig=revert))
    assert got == ("PreconditionFailed", "The request failed because it didn't meet the preconditions in one or more request-header fields."), (
        f"a revert sent with the superseded ETag answered {got!r}"
    )

    after = cf.get_distribution_config(Id=dist_id)
    kept_path = after["DistributionConfig"]["Origins"]["Items"][0]["OriginPath"]
    assert kept_path == "/second", f"after the refused revert the origin path reads {kept_path!r}"
    assert after["ETag"] == current, (
        f"the refused revert moved the ETag from {current!r} to {after['ETag']!r}"
    )

    status = _deployed(cf, dist_id)
    assert status == "Deployed", f"GetDistribution settled on {status!r}"
    _edge_serves(page, headers, ctx.http_verify, second_bytes,
                 "the edge serving the /second object after the update deployed")

    reverted = cf.update_distribution(Id=dist_id, IfMatch=current, DistributionConfig=revert)
    assert reverted["ETag"] != current, "the accepted revert kept the ETag it was sent with"
    path_now = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["Origins"]["Items"][0]["OriginPath"]
    assert path_now == "/first", f"the revert sent with the current ETag left origin path {path_now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
