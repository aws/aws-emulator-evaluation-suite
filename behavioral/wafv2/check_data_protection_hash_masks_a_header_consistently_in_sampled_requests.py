"""data-protection-hash-masks-a-header-consistently-in-sampled-requests."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-hash-masks-a-header-consistently-in-sampled-requests"
GROUP = "data-protection"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_STAGE = "probe"
_ACTIVE_WAIT_S = 300.0
_SAMPLE_WAIT_S = 600.0
_GUARDED = "x-member-ref"
_TAG = "x-probe-tag"
_GATE = "x-gate"
_FIRST = "member-alpha-7731"
_SECOND = "member-bravo-0482"
_EACH = 3
_SHA256_B64 = re.compile(r"[A-Za-z0-9+/]{43}=")


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, kept inside the time the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 90.0))


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _status(ctx, url: str, headers: dict) -> int | None:
    """The HTTP status of a GET, or None while the stage does not answer yet."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return None


def _mock_stage(ctx) -> tuple[str, str]:
    """A REST API whose root GET answers 200 from a mock integration, deployed to one stage."""
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-hashprot-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200", responseTemplates={"application/json": "{}"})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{_STAGE}"
    return ctx.api_url(api_id, _STAGE), stage_arn


def _header_rule(name: str, priority: int, header: str, value: str, how: str,
                 action: dict) -> dict:
    return {
        "Name": name, "Priority": priority, "Action": action,
        "Statement": {"ByteMatchStatement": {
            "FieldToMatch": {"SingleHeader": {"Name": header}},
            "SearchString": value.encode(), "PositionalConstraint": how,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                             "MetricName": name},
    }


def _drop_acl(waf, name: str, acl_id: str) -> None:
    try:
        token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _attach(waf, acl_arn: str, stage_arn: str) -> None:
    """Associate, retrying while a freshly deployed stage is not yet visible to WAF."""
    pause = 2.0
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """HASH data protection on one header replaces its value in GetSampledRequests with the
    Base64 of a 32-byte SHA-256 digest, equal for equal values and different for different ones.
    """
    waf = ctx.client("wafv2")
    base, stage_arn = _mock_stage(ctx)
    marker = ctx.unique_name("tally-")
    protection = {"DataProtections": [{
        "Field": {"FieldType": "SINGLE_HEADER", "FieldKeys": [_GUARDED]},
        "Action": "HASH",
    }]}
    acl_name = ctx.unique_name("sim2real-hashprot-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        Rules=[_header_rule("gate", 0, _GATE, "closed", "EXACTLY", {"Block": {}}),
               _header_rule("tally", 1, _TAG, marker, "STARTS_WITH", {"Count": {}})],
        DataProtectionConfig=protection,
        VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": False,
                          "MetricName": "hashprot"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda aid=acl["Id"]: _drop_acl(waf, acl_name, aid))
    _attach(waf, acl["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn),
                             "WAFNonexistentItemException"))

    # The association takes effect asynchronously; wait until the gate rule blocks.
    deadline = time.monotonic() + _wait_s(ctx, _ACTIVE_WAIT_S)
    streak, last = 0, None
    while streak < 3:
        last = _status(ctx, base, {_GATE: "closed"})
        streak = streak + 1 if last == 403 else 0
        if streak < 3:
            assert time.monotonic() < deadline, (
                f"the gate rule never blocked through the stage; last status {last!r}")
            time.sleep(2)

    start = datetime.now(timezone.utc) - timedelta(minutes=2)
    sent = {}
    for label, value in (("a", _FIRST), ("b", _SECOND)):
        for i in range(_EACH):
            tag = f"{marker}-{label}{i}"
            sent[tag] = value
            got = _status(ctx, base, {_GUARDED: value, _TAG: tag})
            assert got == 200, f"the counted request {tag!r} answered {got!r}, expected 200"

    def samples() -> dict:
        page = waf.get_sampled_requests(
            WebAclArn=acl["ARN"], RuleMetricName="tally", Scope=_SCOPE, MaxItems=100,
            TimeWindow={"StartTime": start,
                        "EndTime": datetime.now(timezone.utc) + timedelta(minutes=1)})
        found = {}
        for s in page.get("SampledRequests", []):
            hdrs = {h["Name"].lower(): h["Value"] for h in s["Request"]["Headers"]}
            if hdrs.get(_TAG) in sent:
                found[hdrs[_TAG]] = hdrs
        return found

    def enough(found: dict) -> bool:
        firsts = [t for t in found if sent[t] == _FIRST]
        return len(firsts) >= 2 and any(sent[t] == _SECOND for t in found)

    deadline = time.monotonic() + _wait_s(ctx, _SAMPLE_WAIT_S)
    found, pause = samples(), 2.0
    while not enough(found):
        assert time.monotonic() < deadline, (
            f"GetSampledRequests sampled only {sorted(found)!r} of the requests sent")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        found = samples()

    digests = {}
    for tag, hdrs in found.items():
        value = sent[tag]
        digest = hdrs.get(_GUARDED)
        assert digest, f"the sample of {tag!r} carries no {_GUARDED} header: {sorted(hdrs)!r}"
        assert value not in digest, (
            f"the protected header of {tag!r} still shows its value: {digest!r}")
        assert digest != "REDACTED", f"HASH protection substituted {digest!r} instead of hashing"
        assert _SHA256_B64.fullmatch(digest), (
            f"the digest of {tag!r} is not the 44-character Base64 of 32 bytes: {digest!r}")
        leaked = sorted(n for n, v in hdrs.items() if value in v)
        assert not leaked, f"the protected value of {tag!r} appears under {leaked!r}"
        digests.setdefault(value, set()).add(digest)
    assert len(digests[_FIRST]) == 1, (
        f"one header value hashed to several digests: {sorted(digests[_FIRST])!r}")
    assert digests[_FIRST].isdisjoint(digests[_SECOND]), (
        f"two different header values hashed to the same digest {sorted(digests[_FIRST])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
