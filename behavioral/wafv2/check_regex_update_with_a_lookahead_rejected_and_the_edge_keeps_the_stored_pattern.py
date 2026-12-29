"""regex-update-with-a-lookahead-rejected-and-the-edge-keeps-the-stored-pattern."""
from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "regex-update-with-a-lookahead-rejected-and-the-edge-keeps-the-stored-pattern"
GROUP = "rule-evaluation"
SERVICES = ["wafv2"]

STAGE = "live"
# A path WAF inspects on a REST API stage starts with the stage name.
REGEX = f"^/{STAGE}/orders/[0-9]+$"
# A lookahead is outside the supported syntax; a non-capturing alternation says the same inside it.
LOOKAHEAD = f"^/{STAGE}/(?=orders/|carts/)[a-z]+/[0-9]+$"
EXPECTED_MESSAGE = ("Error reason: The parameter contains formatting that is not valid., "
                    f"field: null, parameter: {LOOKAHEAD}")
NON_CAPTURING = f"^/{STAGE}/(?:orders|carts)/[0-9]+$"

# A REST API id is ten lowercase alphanumerics; a web ACL id is a UUID.
_API_ID = re.compile(r"[a-z0-9]{10}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Ceilings on bounded polls to an observable state; none of them is asserted.
_ASSOCIATE_CAP_S = 420.0
_EDGE_CAP_S = 360.0
_SETTLED_READS = 3


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, ceiling):
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 120.0))


def _status(ctx, url):
    """HTTP status of a GET, or None when nothing answered."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as r:  # noqa: S310
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        return None


def _settle(ctx, url, want, what):
    """Poll until `want` answers several reads in a row; raise naming the last status."""
    deadline = time.monotonic() + _cap(ctx, _EDGE_CAP_S)
    run, last = 0, None
    while True:
        last = _status(ctx, url)
        run = run + 1 if last == want else 0
        if run >= _SETTLED_READS:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected HTTP {want} to hold, last answer {last!r}")
        time.sleep(2.0)


def _delete_api(ag, api_id):
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    delay = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 40.0)


def _delete_acl(w, name, acl_id):
    """Delete with a fresh lock token; an association can take a moment to release."""
    delay = 2.0
    for attempt in range(10):
        try:
            token = w.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            w.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _disassociate(w, arn):
    try:
        w.disassociate_web_acl(ResourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _mock_api(ctx, ag):
    """A REST API whose every path answers 200 from a mock integration, deployed to STAGE."""
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-wafrx-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    assert _API_ID.fullmatch(api_id), f"CreateRestApi returned id {api_id!r}"
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    proxy = ag.create_resource(restApiId=api_id, parentId=root, pathPart="{proxy+}")["id"]
    ag.put_method(restApiId=api_id, resourceId=proxy, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=proxy, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=proxy, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=proxy, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"served": true}'})
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    return api_id


def _associate(ctx, w, acl_arn, stage_arn):
    """A new stage is refused as unavailable until WAF can see it; retry that code only."""
    deadline = time.monotonic() + _cap(ctx, _ASSOCIATE_CAP_S)
    delay = 2.0
    while True:
        try:
            w.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"stage never became associable: {exc.response['Error']!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rule(regex):
    return {
        "Name": "orders-by-number",
        "Priority": 0,
        "Action": {"Block": {}},
        "Statement": {"RegexMatchStatement": {
            "RegexString": regex,
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "ordersByNumber"},
    }


_ACL_VIS = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": "regexUpdateAcl"}


def _stored_regex(w, name, acl_id):
    got = w.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    return got["WebACL"]["Rules"][0]["Statement"]["RegexMatchStatement"]["RegexString"], got["LockToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """UpdateWebACL refuses a regex with a lookahead, leaving the stored pattern enforcing at the
    edge; the same paths written as a non-capturing alternation are accepted and enforced.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-regex-pattern-support.html
    """
    ag = ctx.client("apigateway")
    w = ctx.client("wafv2")

    api_id = _mock_api(ctx, ag)
    base = ctx.rest_api_url(api_id, STAGE).rstrip("/")
    _settle(ctx, f"{base}/orders/42", 200, "the stage before any web ACL")

    name = ctx.unique_name("sim2real-behav-wafrx-")
    summary = w.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[_rule(REGEX)],
        VisibilityConfig=_ACL_VIS, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda i=acl_id: _delete_acl(w, name, i))
    assert _UUID.fullmatch(summary["Id"]), f"CreateWebACL returned Id {summary['Id']!r}"
    arn_form = (rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{re.escape(ctx.account)}:regional/webacl/"
                rf"{re.escape(name)}/{re.escape(summary['Id'])}")
    assert re.fullmatch(arn_form, summary["ARN"]), f"CreateWebACL returned ARN {summary['ARN']!r}"

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{STAGE}"
    _associate(ctx, w, summary["ARN"], stage_arn)
    ctx.on_cleanup(lambda a=stage_arn: _disassociate(w, a))

    _settle(ctx, f"{base}/orders/42", 403, "the stored pattern before the refused update")
    _settle(ctx, f"{base}/carts/7", 200, "a path outside the stored pattern")

    regex_before, token = _stored_regex(w, name, acl_id)
    assert regex_before == REGEX, f"stored RegexString {regex_before!r}, sent {REGEX!r}"

    code, message = _error(lambda: w.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[_rule(LOOKAHEAD)], VisibilityConfig=_ACL_VIS))
    assert code == "WAFInvalidParameterException", f"lookahead refused with {code!r}: {message!r}"
    assert message == EXPECTED_MESSAGE, f"lookahead refusal message {message!r}"

    regex_after, token_after = _stored_regex(w, name, acl_id)
    assert regex_after == REGEX, f"after the refused update the stored RegexString is {regex_after!r}"
    assert token_after == token, "the refused update rotated the web ACL's lock token"
    _settle(ctx, f"{base}/orders/42", 403, "the stored pattern after the refused update")
    _settle(ctx, f"{base}/carts/7", 200, "a path only the refused pattern would match")

    w.update_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token_after,
                     DefaultAction={"Allow": {}}, Rules=[_rule(NON_CAPTURING)],
                     VisibilityConfig=_ACL_VIS)
    regex_new, _ = _stored_regex(w, name, acl_id)
    assert regex_new == NON_CAPTURING, f"accepted update stored RegexString {regex_new!r}"
    _settle(ctx, f"{base}/carts/7", 403, "a path the accepted non-capturing pattern matches")
    _settle(ctx, f"{base}/orders/42", 403, "the other branch of the accepted pattern")
    _settle(ctx, f"{base}/wishlists/7", 200, "a path outside both branches")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
