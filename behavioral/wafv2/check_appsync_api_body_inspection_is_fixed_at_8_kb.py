"""appsync-api-body-inspection-is-fixed-at-8-kb."""
from __future__ import annotations

import http.client
import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-api-body-inspection-is-fixed-at-8-kb"
GROUP = "body-inspection"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
# AppSync forwards only the first 8 KB of a request body to WAF, and the limit is not configurable.
_APPSYNC_LIMIT = 8 * 1024
_SCHEMA_BUDGET_S = 120.0
_API_READY_BUDGET_S = 180.0
_ASSOCIATE_BUDGET_S = 420.0
_RULE_BUDGET_S = 360.0
# The web ACL's own refusal status, distinct from the 401 or 403 that AppSync's IAM check returns.
_WAF_STATUS = 406
_QUERY = "query($p:String){echo(pad:$p)}"
_SDL = "type Query { echo(pad: String): String }\nschema { query: Query }\n"
_RESOLVER_JS = """
export function request(ctx) { return { payload: null }; }
export function response(ctx) {
  const mark = ctx.request.headers["x-amzn-waf-verdict"] || "";
  return "%s|" + mark;
}
"""


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _graphql(ctx, url: str, body: bytes, tls) -> tuple:
    """(status, text) of one SigV4-signed GraphQL POST; (None, reason) with no HTTP answer."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as exc:
        return None, repr(exc)


def _wait(ctx, fn, ok, budget_s: float, label: str):
    """Repeat ``fn`` until ``ok`` holds on its result, within the check's remaining time."""
    left = ctx.time_left()
    budget = budget_s if left is None else max(5.0, min(budget_s, left - 90.0))
    stop = time.monotonic() + budget
    while True:
        value = fn()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen within {budget:.0f}s; last {value!r}")
        time.sleep(2.0)


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _drop_api(appsync, api_id: str) -> None:
    try:
        appsync.delete_graphql_api(apiId=api_id)
    except ClientError as exc:
        if _err(exc) != "NotFoundException":
            raise


def _drop_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL, re-reading its lock token while WAF still records the association."""
    for n in range(10):
        try:
            lock = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock)
            return
        except ClientError as exc:
            code = _err(exc)
            if code == "WAFNonexistentItemException":
                return
            if n == 9 or code not in ("WAFAssociatedItemException", "WAFOptimisticLockException"):
                raise
            time.sleep(min(30.0, 2.0 * 2 ** n))


def _unbind(waf, api_arn: str) -> None:
    try:
        waf.disassociate_web_acl(ResourceArn=api_arn)
    except ClientError as exc:
        if _err(exc) != "WAFNonexistentItemException":
            raise


def _classify(answer: tuple, marks: tuple) -> str:
    """'matched' when the Allow rule's header reached the resolver, 'blocked' for the web ACL's
    own refusal, 'bare' when the resolver ran with no web ACL acting yet."""
    origin, seen_mark, refusal = marks
    status, text = answer
    if status == _WAF_STATUS and text == refusal:
        return "blocked"
    if status == 200:
        try:
            echoed = (json.loads(text).get("data") or {}).get("echo")
        except ValueError:
            echoed = None
        if echoed == f"{origin}|{seen_mark}":
            return "matched"
        if echoed == f"{origin}|":
            return "bare"
    return f"other {status!r}: {text[:160]!r}"


def _verdict_of(ctx, url: str, body: bytes, tls, marks: tuple, want: str, label: str) -> str:
    """Send ``body`` until the web ACL acts on it; the opposite verdict fails at once."""
    opposite = {"matched": "blocked", "blocked": "matched"}[want]

    def send():
        got = _classify(_graphql(ctx, url, body, tls), marks)
        assert got != opposite and not got.startswith("other"), (
            f"{label} answered {got!r}, expected {want!r}"
        )
        return got

    return _wait(ctx, send, lambda v: v == want, _RULE_BUDGET_S, f"{label} to be {want}")


def _body(prefix: bytes, pad: int, needle: bytes, suffix: bytes) -> bytes:
    return prefix + b"a" * pad + needle + suffix


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """WAF inspects only the first 8 KB of a GraphQL request body AppSync forwards: a search
    string ending at byte 8,192 matches, the same string starting at byte 8,192 does not.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html
    """
    appsync = ctx.client("appsync")
    waf = ctx.client("wafv2")
    tls = _tls(ctx.http_verify)
    origin = "resolver" + secrets.token_hex(5)
    marks = (origin, "hit" + secrets.token_hex(5), "waf" + secrets.token_hex(5))
    needle = ("mark" + secrets.token_hex(8)).encode()

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-waf-8kb-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    ctx.on_cleanup(lambda i=api["apiId"]: _drop_api(appsync, i))
    api_id, api_arn = api["apiId"], api["arn"]
    assert re.fullmatch(rf"arn:[^:]+:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/"
                        rf"{re.escape(api_id)}", api_arn), f"unexpected API ARN shape {api_arn!r}"

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    def schema_state():
        state = appsync.get_schema_creation_status(apiId=api_id)
        assert state["status"] != "FAILED", f"schema creation failed: {state!r}"
        return state["status"]

    _wait(ctx, schema_state, lambda s: s == "SUCCESS", _SCHEMA_BUDGET_S, "schema creation")
    source = appsync.create_data_source(apiId=api_id, name="none" + secrets.token_hex(4),
                                        type="NONE")["dataSource"]["name"]
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="echo",
                            dataSourceName=source, kind="UNIT",
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
                            code=_RESOLVER_JS % origin)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    prefix = json.dumps({"query": _QUERY, "variables": {"p": ""}})
    head, tail = prefix[:-3].encode(), prefix[-3:].encode()
    assert tail == b'"}}', f"unexpected request framing {prefix!r}"
    inside = _body(head, _APPSYNC_LIMIT - len(head) - len(needle), needle, tail)
    outside = _body(head, _APPSYNC_LIMIT - len(head), needle, tail)
    where = (inside.index(needle) + len(needle), outside.index(needle), len(outside))
    assert where[:2] == (_APPSYNC_LIMIT, _APPSYNC_LIMIT) and where[2] < 2 * _APPSYNC_LIMIT, (
        f"the mark sits at {where!r}, not at the 8 KB boundary"
    )

    first = _wait(ctx, lambda: _graphql(ctx, url, outside, tls), lambda a: a[0] == 200,
                  _API_READY_BUDGET_S, "the GraphQL endpoint to serve")
    assert _classify(first, marks) == "bare", f"the resolver answered {first!r} before WAF"

    acl_name = ctx.unique_name("sim2real-waf-8kb-acl-")
    metric = acl_name.replace("-", "")[:100]
    quiet = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE,
        DefaultAction={"Block": {"CustomResponse": {"ResponseCode": _WAF_STATUS,
                                                    "CustomResponseBodyKey": "deny"}}},
        CustomResponseBodies={"deny": {"ContentType": "TEXT_PLAIN", "Content": marks[2]}},
        Rules=[{
            "Name": "allow-marked-body", "Priority": 0,
            "Action": {"Allow": {"CustomRequestHandling": {
                "InsertHeaders": [{"Name": "verdict", "Value": marks[1]}]}}},
            "Statement": {"ByteMatchStatement": {
                "SearchString": needle, "PositionalConstraint": "CONTAINS",
                "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            }},
            "VisibilityConfig": {**quiet, "MetricName": metric + "rule"},
        }],
        VisibilityConfig={**quiet, "MetricName": metric},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=acl["Id"]: _drop_acl(waf, n, i))

    def bind():
        try:
            waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=api_arn)
            return "bound"
        except ClientError as exc:
            if _err(exc) != "WAFUnavailableEntityException":
                raise
            return _err(exc)

    _wait(ctx, bind, lambda r: r == "bound", _ASSOCIATE_BUDGET_S, "AssociateWebACL")
    ctx.on_cleanup(lambda a=api_arn: _unbind(waf, a))
    held = _wait(ctx, lambda: waf.get_web_acl_for_resource(ResourceArn=api_arn).get("WebACL")
                 or {}, lambda w: w.get("Id") == acl["Id"], 120.0, "GetWebACLForResource")
    assert held["Name"] == acl_name, f"the API reports web ACL {held.get('Name')!r}"

    small = json.dumps({"query": _QUERY, "variables": {"p": needle.decode()}}).encode()
    plain = json.dumps({"query": _QUERY, "variables": {"p": "plain"}}).encode()
    controls = (_verdict_of(ctx, url, small, tls, marks, "matched", "a short body with the mark"),
                _verdict_of(ctx, url, plain, tls, marks, "blocked", "a short body without it"))
    assert controls == ("matched", "blocked"), f"the controls answered {controls!r}"

    edge = (_verdict_of(ctx, url, inside, tls, marks, "matched",
                        f"a body whose mark ends at byte {_APPSYNC_LIMIT}"),
            _verdict_of(ctx, url, outside, tls, marks, "blocked",
                        f"a body whose mark starts at byte {_APPSYNC_LIMIT}"))
    assert edge == ("matched", "blocked"), f"the 8 KB boundary answered {edge!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
