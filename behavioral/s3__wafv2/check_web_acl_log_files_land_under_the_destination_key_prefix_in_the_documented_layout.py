"""web-acl-log-files-land-under-the-destination-key-prefix-in-the-documented-layout."""
from __future__ import annotations

import gzip
import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-acl-log-files-land-under-the-destination-key-prefix-in-the-documented-layout"
GROUP = "logging-delivery"
SERVICES = ["s3", "wafv2"]

_SCOPE = "REGIONAL"
_STAGE = "probe"
_KEY_PREFIX = "edge-traffic"
_HEADER = "x-sim2real-probe"
_RULE = "block-probe-header"
_TAG = {"Key": "sim2real", "Value": CHECK}


def _drop(undo, *gone_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _empty_then_delete(s3, name):
    """Empty and delete the bucket; a log file flushed during the empty is removed on a later pass."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 * (attempt + 1))


def _budget_s(ctx, cap_s):
    """``cap_s`` bounded by what the runner leaves the check, less a margin for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(0.0, min(cap_s, left - 60.0))


def _credentials(ctx):
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "the run handed the check no credentials to sign stage requests with"
    return akid, secret, env.get("AWS_SESSION_TOKEN")


def _signed_get(ctx, url, creds, headers):
    """``(status, body)`` of a SigV4-signed GET to the stage."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    req = AWSRequest(method="GET", url=url, headers=dict(headers))
    SigV4Auth(Credentials(*creds), "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=20, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _make_stage(ctx, apigw):
    """A REST API stage whose GET / answers 200 from a mock integration, behind IAM auth."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={_TAG["Key"]: _TAG["Value"]},
    )["id"]
    ctx.on_cleanup(_drop(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        statusCode="200",
        responseTemplates={"application/json": '{"served": "origin"}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return api_id


def _make_web_acl(ctx, waf, name, token):
    visibility = {
        "SampledRequestsEnabled": False,
        "CloudWatchMetricsEnabled": False,
        "MetricName": name.replace("-", ""),
    }
    rule = {
        "Name": _RULE,
        "Priority": 0,
        "Action": {"Block": {}},
        "Statement": {
            "ByteMatchStatement": {
                "SearchString": token.encode(),
                "FieldToMatch": {"SingleHeader": {"Name": _HEADER}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                "PositionalConstraint": "EXACTLY",
            }
        },
        "VisibilityConfig": {**visibility, "MetricName": "blockprobeheader"},
    }
    made = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction={"Allow": {}},
        Rules=[rule],
        VisibilityConfig=visibility,
        Tags=[_TAG],
    )["Summary"]

    def _delete():
        lock = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=made["Id"])["LockToken"]
        waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=made["Id"], LockToken=lock)

    ctx.on_cleanup(_drop(_delete, "WAFNonexistentItemException"))
    return made["ARN"]


def _associate(waf, acl_arn, stage_arn):
    """Associate, waiting out the short window in which a new stage is not yet attachable."""
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 60))


def _records(s3, bucket, key):
    raw = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def _carries_token(record, token):
    headers = record.get("httpRequest", {}).get("headers", [])
    return any(h.get("name", "").lower() == _HEADER and h.get("value") == token for h in headers)


def _put_once_visible(waf, acl_arn, destination_arn):
    """PutLoggingConfiguration, repeated while WAF does not yet see the bucket just created."""
    for attempt in range(10):
        try:
            return waf.put_logging_configuration(
                LoggingConfiguration={
                    "ResourceArn": acl_arn,
                    "LogDestinationConfigs": [destination_arn],
                }
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A web ACL logging to a bucket ARN with a key prefix writes gzipped JSON log files under
    prefix/AWSLogs/account/WAFLogs/Region/acl-name/time/, the file named after the same values.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html
    """
    waf = ctx.client("wafv2")
    s3 = ctx.client("s3")
    apigw = ctx.client("apigateway")
    token = ctx.unique_name("probe-")
    acl_name = ctx.unique_name("sim2real-xsvc-acl-")

    bucket = ctx.unique_name("aws-waf-logs-sim2real-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_drop(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    acl_arn = _make_web_acl(ctx, waf, acl_name, token)
    destination = f"arn:aws:s3:::{bucket}/{_KEY_PREFIX}"
    ctx.on_cleanup(
        _drop(
            lambda: waf.delete_logging_configuration(ResourceArn=acl_arn),
            "WAFNonexistentItemException",
        )
    )
    stored = _put_once_visible(waf, acl_arn, destination)["LoggingConfiguration"]
    assert stored["LogDestinationConfigs"] == [destination], (
        f"the destination was stored as {stored['LogDestinationConfigs']!r}, expected the prefixed ARN"
    )

    api_id = _make_stage(ctx, apigw)
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{_STAGE}"
    _associate(waf, acl_arn, stage_arn)
    ctx.on_cleanup(
        _drop(
            lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
            "WAFNonexistentItemException",
        )
    )

    url = ctx.api_url(api_id, _STAGE) + "/"
    creds = _credentials(ctx)
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    status, body = _signed_get(ctx, url, creds, {_HEADER: token})
    while status != 403:
        assert time.monotonic() < deadline, (
            f"the request carrying the blocked header still answered {status} {body[:200]!r}"
        )
        time.sleep(2)
        status, body = _signed_get(ctx, url, creds, {_HEADER: token})
    allowed = _signed_get(ctx, url, creds, {_HEADER: "not-the-token"})
    assert allowed[0] == 200, f"a request with another header value answered {allowed!r}, expected 200"

    layout = re.compile(
        rf"^{re.escape(_KEY_PREFIX)}/AWSLogs/{ctx.account}/WAFLogs/{re.escape(ctx.region)}/"
        rf"{re.escape(acl_name)}/(\d{{4}})/(\d{{2}})/(\d{{2}})/(\d{{2}})/(\d{{2}})/"
        rf"{ctx.account}_waflogs_{re.escape(ctx.region)}_{re.escape(acl_name)}_"
        rf"(\d{{8}})T(\d{{4}})Z_[0-9a-f]+\.log\.gz$"
    )
    # Log files are published at 5-minute intervals, so the wait spans more than one interval.
    deadline = time.monotonic() + _budget_s(ctx, 900.0)
    pause, seen, blocked = 2.0, {}, None
    while blocked is None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                if obj["Key"] in seen:
                    continue
                if obj["Key"].endswith("/"):
                    seen[obj["Key"]] = [] if obj["Size"] == 0 else [{"size": obj["Size"]}]
                    continue
                seen[obj["Key"]] = _records(s3, bucket, obj["Key"])
                for rec in seen[obj["Key"]]:
                    if _carries_token(rec, token) and rec.get("action") == "BLOCK":
                        blocked = (obj["Key"], rec)
        if blocked is None:
            assert time.monotonic() < deadline, (
                f"no log file holding the blocked request arrived; {len(seen)} file(s) seen"
            )
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    folder = f"{_KEY_PREFIX}/AWSLogs/{ctx.account}/WAFLogs/{ctx.region}/{acl_name}/"
    files = {}
    for key, recs in seen.items():
        if key.endswith("/"):
            # A zero-byte folder marker may sit on the path; it must still be under the prefix.
            assert folder.startswith(key) and not recs, (
                f"folder object {key!r} is not an ancestor of {folder!r} or is not empty"
            )
        else:
            files[key] = recs
    assert blocked[0] in files, f"the blocked request was found in {blocked[0]!r}, not a log file"
    for key, recs in files.items():
        m = layout.match(key)
        assert m, f"log file key {key!r} does not follow prefix/AWSLogs/account/WAFLogs/Region/acl/"
        year, month, day, hour, minute, stamp_day, stamp_time = m.groups()
        assert (stamp_day, stamp_time) == (f"{year}{month}{day}", f"{hour}{minute}"), (
            f"log file {key!r} is in folder {year}/{month}/{day}/{hour}/{minute} but is stamped "
            f"{stamp_day}T{stamp_time}Z"
        )
        assert recs, f"log file {key!r} decompressed to no records"
        foreign = [r.get("webaclId") for r in recs if r.get("webaclId") != acl_arn]
        assert not foreign, f"log file {key!r} holds records of other web ACLs: {foreign!r}"

    _, rec = blocked
    assert rec.get("terminatingRuleId") == _RULE, (
        f"the blocked request's record names terminating rule {rec.get('terminatingRuleId')!r}"
    )
    assert rec.get("terminatingRuleType") == "REGULAR", (
        f"the blocked request's record has terminatingRuleType {rec.get('terminatingRuleType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
