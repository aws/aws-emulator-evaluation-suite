"""default-block-applies-to-count-only-matches-but-not-to-an-allow-match."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-block-applies-to-count-only-matches-but-not-to-an-allow-match"
GROUP = "rule-evaluation"
SERVICES = ["wafv2", "apigateway"]

_WAF_FORBIDDEN = '{"message":"Forbidden"}'
_PASS_HEADER = "x-route"
_TALLY_HEADER = "x-tally"
_STEADY = 3
_ENFORCE_WAIT_S = 240
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _signed_get(ctx, url: str, headers: dict) -> tuple[int | None, str]:
    """A SigV4-signed GET to the stage; (None, reason) when nothing answered."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(raw, timeout=15, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _steady(ctx, url: str, headers: dict, want: int, wait_s: float) -> tuple[int | None, str]:
    """Poll until _STEADY consecutive answers carry status want; raises on timeout."""
    deadline = time.monotonic() + wait_s
    run, last = 0, (None, "")
    while True:
        last = _signed_get(ctx, url, headers)
        run = run + 1 if last[0] == want else 0
        if run >= _STEADY:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{headers!r} never answered {want} steadily; last {last!r}")
        time.sleep(2)


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate-limited per account: back off on TooManyRequests, a few times."""
    for attempt in range(6):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Delete with a fresh lock token, waiting out a disassociation that has not settled."""
    for attempt in range(8):
        try:
            token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _associate(waf, acl_arn: str, stage_arn: str) -> None:
    """A stage just deployed is unknown to WAF for a short while."""
    for attempt in range(8):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _header_rule(name: str, priority: int, header: str, value: str, action: dict) -> dict:
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"ByteMatchStatement": {
            "SearchString": value.encode(),
            "FieldToMatch": {"SingleHeader": {"Name": header}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": action,
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": name},
    }


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """With DefaultAction Block, a request an Allow rule matches is served, while one only a Count
    rule matches still gets the default: Count does not terminate evaluation, Allow does.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-default-action.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-dfa-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_rest_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"the REST API id is {len(api_id)} characters, not 10 lowercase alphanumerics")
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"served":"origin"}'})
    stage = "probe"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    url = ctx.rest_api_url(api_id, stage)

    status, body = _steady(ctx, url, {}, 200, _cap(ctx, 90))
    assert body == '{"served":"origin"}', f"the unprotected stage answered {status} {body!r}"

    acl_name = ctx.unique_name("sim2real-dfa-")
    rules = [
        _header_rule("tally-only", 0, _TALLY_HEADER, "seen", {"Count": {}}),
        _header_rule("route-pass", 1, _PASS_HEADER, "pass", {"Allow": {}}),
    ]
    summary = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Block": {}}, Rules=rules,
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": acl_name},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=summary["Id"]: _delete_acl(waf, n, i))
    assert re.fullmatch(_UUID, summary["Id"]), "the web ACL Id is not a lowercase UUID"
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{ctx.region}:{ctx.account}:regional/webacl/"
        rf"{re.escape(acl_name)}/{re.escape(summary['Id'])}", summary["ARN"]), (
        "the web ACL ARN is not the regional webacl ARN of its name and Id")

    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"
    _associate(waf, summary["ARN"], stage_arn)
    ctx.on_cleanup(_teardown(lambda s=stage_arn: waf.disassociate_web_acl(ResourceArn=s),
                             "WAFNonexistentItemException"))
    bound = waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL") or {}
    assert bound.get("Id") == summary["Id"], f"the stage reads back web ACL {bound.get('Id')!r}"

    status, body = _steady(ctx, url, {}, 403, _cap(ctx, _ENFORCE_WAIT_S))
    assert body == _WAF_FORBIDDEN, f"a request no rule matched got {status} {body!r}"

    status, body = _steady(ctx, url, {_PASS_HEADER: "pass"}, 200, _cap(ctx, 60))
    assert body == '{"served":"origin"}', (
        f"a request the Allow rule matched answered {status} {body!r}, not the origin's body")

    status, body = _steady(ctx, url, {_TALLY_HEADER: "seen"}, 403, _cap(ctx, 60))
    assert body == _WAF_FORBIDDEN, (
        f"a request only the Count rule matched answered {status} {body!r}; "
        "the default Block should still apply")

    status, body = _steady(ctx, url, {_TALLY_HEADER: "seen", _PASS_HEADER: "pass"}, 200,
                           _cap(ctx, 60))
    assert body == '{"served":"origin"}', (
        f"a request matching Count then Allow answered {status} {body!r}, not the origin's body")

    status, body = _signed_get(ctx, url, {_PASS_HEADER: "passed"})
    assert (status, body) == (403, _WAF_FORBIDDEN), (
        f"a header value one character off the Allow rule's EXACTLY match answered {status} {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
