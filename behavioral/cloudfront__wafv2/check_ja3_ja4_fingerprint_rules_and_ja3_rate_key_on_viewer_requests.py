"""ja3-ja4-fingerprint-rules-and-ja3-rate-key-on-viewer-requests."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ja3-ja4-fingerprint-rules-and-ja3-rate-key-on-viewer-requests"
GROUP = "tls-fingerprint-rules"
SERVICES = ["cloudfront", "wafv2"]

#: CLOUDFRONT-scope web ACLs, their log groups and CloudFront's control plane live here.
GLOBAL_REGION = "us-east-1"
#: The managed CachingDisabled cache policy: every viewer request reaches WAF and the origin.
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

#: A JA3 value no TLS client produces (32 hex zeros) and a JA4 value in JA4's 36-character form
#: whose first section no client produces.
JA3_NEVER = "0" * 32
JA4_NEVER = "q00i0000zz_000000000000_000000000000"
#: The request header the allow rule admits; every other request falls to the Block default.
KEY_HEADER = "x-viewer-key"
JA3_RULE, JA4_RULE, RATE_RULE, ALLOW_RULE = "ja3-exact", "ja4-exact", "ja3-rate", "viewer-key"
#: Distinct custom block codes, so each answer names the rule that terminated it.
JA3_CODE, JA4_CODE, RATE_CODE = 406, 409, 429
#: The documented minimum rate-based limit, over the shortest evaluation window.
RATE_LIMIT, RATE_WINDOW_S = 10, 60
#: The most requests the rate burst sends before it gives up waiting for the first 429.
BURST_CAP = 150

_DEPLOY_DEADLINE_S = 1200
_SERVE_DEADLINE_S = 600
_LOG_DEADLINE_S = 600
_BURST_DEADLINE_S = 300
_PROPAGATE_DEADLINE_S = 420

_JA3_SHAPE = re.compile(r"^[0-9a-f]{32}$")
_JA4_SHAPE = re.compile(r"^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$")
_DIST_ID_SHAPE = re.compile(r"^[A-Z0-9]{8,20}$")
_UUID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """Exact JA3/JA4 rules with MATCH fallback pass a served HTTPS viewer request, WAF logs both
    fingerprints, a JA3-keyed rate rule blocks one fingerprint past its limit while another is
    served, and each exact rule blocks once set to the logged value.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-caveats.html
    """
    cf = ctx.client("cloudfront", region=GLOBAL_REGION)
    waf = ctx.client("wafv2", region=GLOBAL_REGION)
    logs = ctx.client("logs", region=GLOBAL_REGION)
    s3 = ctx.client("s3")
    viewer_key = ctx.unique_name("vk-")
    run_tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-tlsfp-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": run_tag})
    key = "edge/object.txt"
    body = f"origin object for {viewer_key}\n".encode()
    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="text/plain")

    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-tlsfp-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always", "SigningProtocol": "sigv4"})["OriginAccessControl"]
    oac_id = oac["Id"]
    ctx.on_cleanup(_teardown(lambda i=oac_id: cf.delete_origin_access_control(
        Id=i, IfMatch=cf.get_origin_access_control(Id=i)["ETag"]), "NoSuchOriginAccessControl"))
    assert _DIST_ID_SHAPE.match(oac_id), f"origin access control id has shape {oac_id!r}"

    group = f"aws-waf-logs-{ctx.unique_name('sim2real-xsvc-tlsfp-')}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
             if g["logGroupName"] == group]
    assert len(found) == 1, f"describe_log_groups returned {found!r} for the new group"
    group_arn = found[0]["arn"].removesuffix(":*")
    assert re.fullmatch(rf"arn:[a-z-]+:logs:{GLOBAL_REGION}:{ctx.account}:log-group:"
                        rf"{re.escape(group)}", group_arn), f"log group ARN is {group_arn!r}"

    acl_name = ctx.unique_name("sim2real-xsvc-tlsfp-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope="CLOUDFRONT", DefaultAction={"Block": {}},
        Rules=_rules(JA3_NEVER, JA4_NEVER, viewer_key),
        VisibilityConfig=_visibility(acl_name), Tags=run_tag)["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]
    ctx.on_cleanup(lambda n=acl_name, i=acl_id: _delete_web_acl(waf, n, i))
    assert _UUID_SHAPE.match(acl_id), f"web ACL id has shape {acl_id!r}"
    assert re.fullmatch(rf"arn:[a-z-]+:wafv2:{GLOBAL_REGION}:{ctx.account}:global/webacl/"
                        rf"{re.escape(acl_name)}/{acl_id}", acl_arn), f"web ACL ARN is {acl_arn!r}"

    waf.put_logging_configuration(LoggingConfiguration={
        "ResourceArn": acl_arn, "LogDestinationConfigs": [group_arn]})
    ctx.on_cleanup(_teardown(lambda a=acl_arn: waf.delete_logging_configuration(ResourceArn=a),
                             "WAFNonexistentItemException"))

    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution_config(
            ctx.unique_name("sim2real-xsvc-tlsfp-"), bucket, ctx.region, oac_id, acl_arn),
        "Tags": {"Items": run_tag}})["Distribution"]
    dist_id, dist_arn = dist["Id"], dist["ARN"]
    ctx.on_cleanup(lambda i=dist_id: _retire_distribution(ctx, cf, i))
    assert _DIST_ID_SHAPE.match(dist_id), f"distribution id has shape {dist_id!r}"
    assert re.fullmatch(rf"arn:[a-z-]+:cloudfront::{ctx.account}:distribution/{dist_id}",
                        dist_arn), f"distribution ARN is {dist_arn!r}"
    _wait_deployed(ctx, cf, dist_id)
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DistributionReadsObjects", "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:{dist_arn.split(':')[1]}:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}}}]}))

    url = f"{ctx.endpoint_url(dist['DomainName'])}/{key}"
    modern, legacy = _tls_contexts(ctx.http_verify)
    keyed = {KEY_HEADER: viewer_key}
    viewer = _Viewer(url, modern)
    twin = _Viewer(url, legacy)

    served = _poll(ctx, lambda: viewer.get("served", keyed), lambda r: r[1] == 200,
                   want_s=_SERVE_DEADLINE_S, interval_s=2.0,
                   what="the keyed request through the distribution answering 200")
    assert served[2] == body, f"the served request returned {served[2][:200]!r}, not the object"
    twin_served = _poll(ctx, lambda: twin.get("twin", keyed), lambda r: r[1] == 200,
                        want_s=120, interval_s=2.0,
                        what="the TLS 1.2 client's keyed request answering 200")
    unkeyed = viewer.get("unkeyed", {})
    assert unkeyed[1] == 403 and body not in unkeyed[2], (
        f"a request without the viewer key answered {unkeyed[1]!r} {unkeyed[2][:200]!r}; "
        f"the web ACL's Block default should answer 403 without the object")

    start_ms = int((time.time() - 900) * 1000)
    records = _poll(ctx, lambda: _records(logs, group, start_ms),
                    lambda r: served[0] in r and twin_served[0] in r and unkeyed[0] in r,
                    want_s=_LOG_DEADLINE_S, interval_s=5.0,
                    what="WAF log records for the served, twin and unkeyed requests")
    first, second, refused = records[served[0]], records[twin_served[0]], records[unkeyed[0]]
    for label, rec in (("served", first), ("twin", second)):
        got = (rec.get("action"), rec.get("terminatingRuleId"), rec.get("httpSourceName"),
               rec.get("httpSourceId"))
        assert got == ("ALLOW", ALLOW_RULE, "CF", dist_id), (
            f"the {label} request's log record has action/terminatingRuleId/httpSourceName/"
            f"httpSourceId {got!r}, expected ('ALLOW', {ALLOW_RULE!r}, 'CF', <distribution id>)")
    assert (refused.get("action"), refused.get("terminatingRuleId")) == ("BLOCK",
                                                                        "Default_Action"), (
        f"the unkeyed request's record has action {refused.get('action')!r} and terminating "
        f"rule {refused.get('terminatingRuleId')!r}, expected BLOCK by Default_Action")
    ja3, ja4 = first.get("ja3Fingerprint", ""), first.get("ja4Fingerprint", "")
    twin_ja3, twin_ja4 = second.get("ja3Fingerprint", ""), second.get("ja4Fingerprint", "")
    for label, value, shape, never in (("ja3Fingerprint", ja3, _JA3_SHAPE, JA3_NEVER),
                                       ("ja4Fingerprint", ja4, _JA4_SHAPE, JA4_NEVER),
                                       ("twin ja3Fingerprint", twin_ja3, _JA3_SHAPE, JA3_NEVER),
                                       ("twin ja4Fingerprint", twin_ja4, _JA4_SHAPE, JA4_NEVER)):
        assert shape.match(value) and value != never, (
            f"the served request's {label} is {value!r}: expected a computed fingerprint of "
            f"pattern {shape.pattern!r}, not the rule's value {never!r}")
    assert ja3 != twin_ja3 and ja4 != twin_ja4, (
        f"the TLS 1.3 and TLS 1.2-only clients logged the same fingerprints: "
        f"{(ja3, ja4)!r} vs {(twin_ja3, twin_ja4)!r}")

    # Every keyed request so far ahead of the burst counts toward the same JA3 aggregate.
    reached_before = viewer.reached
    statuses: list[int | None] = []

    def burst_once():
        answer = viewer.get("burst", keyed)
        statuses.append(answer[1])
        return answer

    # The burst stops at the first answer other than 200, or at BURST_CAP requests.
    limited = _poll(ctx, burst_once,
                    lambda r: r[1] not in (200, None) or len(statuses) >= BURST_CAP,
                    want_s=_BURST_DEADLINE_S, interval_s=1.0,
                    what=f"the rate rule answering {RATE_CODE}")
    assert limited[1] == RATE_CODE, (
        f"{len(statuses)} keyed requests from one TLS client ended on {limited[1]!r} "
        f"{limited[2][:200]!r}, expected the rate rule's {RATE_CODE}: {statuses!r}")
    reached_at_limit = viewer.reached
    assert reached_at_limit > RATE_LIMIT, (
        f"the rate rule answered {RATE_CODE} after only {reached_at_limit} requests from that "
        f"fingerprint ever reached the edge ({reached_before} before the burst); limit is "
        f"{RATE_LIMIT}")
    other = twin.get("twin-under-limit", keyed)
    assert other[1] == 200 and other[2] == body, (
        f"while one JA3 fingerprint is rate limited, a client with another fingerprint from the "
        f"same address answered {other[1]!r} {other[2][:200]!r}, expected the object")

    records = _poll(ctx, lambda: _records(logs, group, start_ms),
                    lambda r: limited[0] in r and other[0] in r,
                    want_s=_LOG_DEADLINE_S, interval_s=5.0,
                    what="WAF log records for the rate-limited and the other-fingerprint request")
    blocked, spared = records[limited[0]], records[other[0]]
    got = (blocked.get("action"), blocked.get("terminatingRuleId"),
           blocked.get("responseCodeSent"), blocked.get("ja3Fingerprint"))
    assert got == ("BLOCK", RATE_RULE, RATE_CODE, ja3), (
        f"the rate-limited request's record has action/terminatingRuleId/responseCodeSent/"
        f"ja3Fingerprint {got!r}, expected ('BLOCK', {RATE_RULE!r}, {RATE_CODE}, {ja3!r})")
    got = (spared.get("action"), spared.get("terminatingRuleId"), spared.get("ja3Fingerprint"))
    assert got == ("ALLOW", ALLOW_RULE, twin_ja3), (
        f"the other fingerprint's record has action/terminatingRuleId/ja3Fingerprint {got!r}, "
        f"expected ('ALLOW', {ALLOW_RULE!r}, {twin_ja3!r})")

    # The exact JA4 rule set to the logged value now terminates ahead of the rate rule.
    _update_rules(waf, acl_name, acl_id, _rules(JA3_NEVER, ja4, viewer_key))
    hit = _poll(ctx, lambda: viewer.get("ja4-match", keyed), lambda r: r[1] == JA4_CODE,
                want_s=_PROPAGATE_DEADLINE_S, interval_s=2.0,
                what=f"the JA4 rule set to {ja4!r} answering {JA4_CODE}")
    assert body not in hit[2], f"the JA4-blocked answer carries the object: {hit[2][:200]!r}"
    other = twin.get("twin-after-ja4", keyed)
    assert other[1] == 200, (
        f"the JA4 rule naming one client's fingerprint also blocked another: {other[1]!r}")

    # The exact JA3 rule set to the logged value terminates ahead of the JA4 rule.
    _update_rules(waf, acl_name, acl_id, _rules(ja3, ja4, viewer_key))
    hit = _poll(ctx, lambda: viewer.get("ja3-match", keyed), lambda r: r[1] == JA3_CODE,
                want_s=_PROPAGATE_DEADLINE_S, interval_s=2.0,
                what=f"the JA3 rule set to {ja3!r} answering {JA3_CODE}")
    assert body not in hit[2], f"the JA3-blocked answer carries the object: {hit[2][:200]!r}"
    other = twin.get("twin-after-ja3", keyed)
    assert other[1] == 200, (
        f"the JA3 rule naming one client's fingerprint also blocked another: {other[1]!r}")


class _Viewer:
    """One TLS client configuration; each GET opens a new connection and carries a unique label."""

    def __init__(self, url: str, context: ssl.SSLContext):
        self.url, self.context, self.reached, self.sent = url, context, 0, 0

    def get(self, label: str, headers: dict) -> tuple[str, int | None, bytes]:
        self.sent += 1
        probe = f"{label}-{self.sent}"
        request = urllib.request.Request(f"{self.url}?probe={probe}", headers=headers)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=20) as resp:
                status, payload = resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            status, payload = exc.code, exc.read()
        except (urllib.error.URLError, OSError) as exc:
            # A new distribution's name can take a while to resolve; the poll quotes it.
            return f"probe={probe}", None, repr(exc).encode()
        self.reached += 1
        return f"probe={probe}", status, payload


def _tls_contexts(verify) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Two verifying client configurations whose Client Hellos differ: default, and TLS 1.2 only."""
    cafile = verify if isinstance(verify, str) else None
    modern = ssl.create_default_context(cafile=cafile)
    legacy = ssl.create_default_context(cafile=cafile)
    legacy.maximum_version = ssl.TLSVersion.TLSv1_2
    return modern, legacy


def _visibility(name: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}


def _exact(field: dict, value: str) -> dict:
    return {"ByteMatchStatement": {
        "SearchString": value.encode(), "FieldToMatch": field, "PositionalConstraint": "EXACTLY",
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}


def _rules(ja3: str, ja4: str, viewer_key: str) -> list[dict]:
    """Exact JA3 and JA4 blocks, a JA3-keyed rate block, then an allow for the viewer key."""
    def block(code: int) -> dict:
        return {"Block": {"CustomResponse": {"ResponseCode": code}}}

    return [
        {"Name": JA3_RULE, "Priority": 0, "Action": block(JA3_CODE),
         "Statement": _exact({"JA3Fingerprint": {"FallbackBehavior": "MATCH"}}, ja3),
         "VisibilityConfig": _visibility(JA3_RULE)},
        {"Name": JA4_RULE, "Priority": 1, "Action": block(JA4_CODE),
         "Statement": _exact({"JA4Fingerprint": {"FallbackBehavior": "MATCH"}}, ja4),
         "VisibilityConfig": _visibility(JA4_RULE)},
        {"Name": RATE_RULE, "Priority": 2, "Action": block(RATE_CODE),
         "Statement": {"RateBasedStatement": {
             "Limit": RATE_LIMIT, "EvaluationWindowSec": RATE_WINDOW_S,
             "AggregateKeyType": "CUSTOM_KEYS",
             "CustomKeys": [{"JA3Fingerprint": {"FallbackBehavior": "MATCH"}}]}},
         "VisibilityConfig": _visibility(RATE_RULE)},
        {"Name": ALLOW_RULE, "Priority": 3, "Action": {"Allow": {}},
         "Statement": _exact({"SingleHeader": {"Name": KEY_HEADER}}, viewer_key),
         "VisibilityConfig": _visibility(ALLOW_RULE)},
    ]


def _update_rules(waf, name: str, acl_id: str, rules: list[dict]) -> None:
    token = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
    waf.update_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id, LockToken=token,
                       DefaultAction={"Block": {}}, Rules=rules, VisibilityConfig=_visibility(name))


def _records(logs, group: str, start_ms: int) -> dict:
    """Every WAF log record in ``group`` since ``start_ms``, keyed by its query string."""
    out: dict = {}
    kwargs = {"logGroupName": group, "startTime": start_ms}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            # The group holds no stream until WAF's first delivery.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return out
            raise
        for event in page.get("events", []):
            record = json.loads(event["message"])
            out[record.get("httpRequest", {}).get("args", "")] = record
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _distribution_config(caller_ref: str, bucket: str, region: str, oac_id: str,
                         acl_arn: str) -> dict:
    return {
        "CallerReference": caller_ref,
        "Comment": "TLS fingerprint rules at the edge",
        "Enabled": True,
        "WebACLId": acl_arn,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "bucket", "DomainName": f"{bucket}.s3.{region}.amazonaws.com",
            "OriginAccessControlId": oac_id, "S3OriginConfig": {"OriginAccessIdentity": ""}}]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "bucket", "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": CACHING_DISABLED},
    }


def _budget(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """``want_s`` bounded by what is left of the runner's budget, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 60.0))


def _poll(ctx, probe, done, *, want_s: float, interval_s: float, what: str):
    deadline = time.monotonic() + _budget(ctx, want_s)
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in time; last answer {last!r}"[:2000])
        # poll-interval: distribution, log delivery and rule propagation reads are paced.
        time.sleep(interval_s)


def _wait_deployed(ctx, cf, dist_id: str) -> str:
    holder = {}

    def status() -> str:
        resp = cf.get_distribution(Id=dist_id)
        holder["etag"] = resp["ETag"]
        return resp["Distribution"]["Status"]

    _poll(ctx, status, lambda s: s == "Deployed", want_s=_DEPLOY_DEADLINE_S, interval_s=10.0,
          what=f"distribution {dist_id} reaching Deployed")
    return holder["etag"]


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Detach the web ACL and disable, wait for Deployed, delete, then read it gone."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config = resp["DistributionConfig"]
    if config["Enabled"] or config.get("WebACLId"):
        config["Enabled"], config["WebACLId"] = False, ""
        cf.update_distribution(Id=dist_id, IfMatch=resp["ETag"], DistributionConfig=config)
    cf.delete_distribution(Id=dist_id, IfMatch=_wait_deployed(ctx, cf, dist_id))

    def gone() -> bool:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _poll(ctx, gone, bool, want_s=_DEPLOY_DEADLINE_S, interval_s=10.0,
          what=f"distribution {dist_id} reading NoSuchDistribution after its delete")


def _delete_web_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL; a just-detached ACL can still read as associated for a while."""
    delay = 2.0
    for attempt in range(8):
        try:
            token = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") \
                    or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
