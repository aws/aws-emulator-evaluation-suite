"""appsync-waf-body-match-on-the-graphql-query-honours-its-text-transformation."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-waf-body-match-on-the-graphql-query-honours-its-text-transformation"
GROUP = "end-to-end"
SERVICES = ["appsync", "wafv2"]

_SDL = "schema { query: Query }\ntype Query { echo: String }\n"
_CODE = (
    "export function request(ctx) { return { payload: '%s' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)

_UUID = r"[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shape(ctx, value, pattern, what):
    """Assert ``value`` full-matches ``pattern`` with ``{region}`` and ``{account}`` filled in."""
    want = pattern.format(region=re.escape(ctx.region), account=re.escape(str(ctx.account)))
    assert isinstance(value, str) and re.fullmatch(want, value), f"{what} is {value!r}"


def _until(fn, done, what, timeout_s=240.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last {result!r}")
        time.sleep(2)


def _backoff(call, retry_code):
    """``call()``, retried with backoff at most 10 times while it raises ``retry_code``."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _query(ctx, url, key, alias):
    """POST ``{ <alias>: echo }``; (status, parsed body), status None when nothing answered."""
    text = "{ %s: echo }" % alias
    req = urllib.request.Request(
        url, data=json.dumps({"query": text}).encode(), method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=20,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")
    except OSError:
        return None, None


def _rule(name, priority, needle, transform):
    off = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    return {
        "Name": name, "Priority": priority, "Action": {"Block": {}},
        "VisibilityConfig": {**off, "MetricName": name},
        "Statement": {"ByteMatchStatement": {
            "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
            "SearchString": needle, "PositionalConstraint": "CONTAINS",
            "TextTransformations": [{"Priority": 0, "Type": transform}],
        }},
    }


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body rule at a GraphQL API refuses queries by their text, after its text transformation.

    LOWERCASE blocks a field alias in any case; NONE blocks only the exact case, so other aliases
    of the same field still reach the resolver.
    """
    appsync = ctx.client("appsync")
    waf = ctx.client("wafv2")
    marker = ctx.unique_name("echo-")

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bodygql-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id, api_arn = api["apiId"], api["arn"]
    _shape(ctx, api_id, r"[a-z0-9]{{26}}", "the GraphQL API id")
    _shape(ctx, api_arn, r"arn:aws[a-z-]*:appsync:{region}:{account}:apis/" + re.escape(api_id),
           "the GraphQL API ARN")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _until(lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "ACTIVE", "FAILED"), "schema creation")
    assert schema in ("SUCCESS", "ACTIVE"), f"schema creation ended {schema!r}"
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="passthrough"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="echo", kind="UNIT",
        dataSourceName="passthrough", code=_CODE % marker,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="echo"),
        "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _shape(ctx, key, r"da2-[a-z0-9]{{26}}", "the API key id")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    # Every alias resolves before any ACL is attached.
    for alias in ("auditfield", "AuditField", "Rawcase", "rawcase", "plain"):
        got = _until(lambda a=alias: _query(ctx, url, key, a), lambda r: r[0] == 200,
                     f"alias {alias} answering 200")
        assert got == (200, {"data": {alias: marker}}), f"unprotected {alias!r}: {got!r}"

    acl_name = ctx.unique_name("sim2real-xsvc-bodyacl-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Allow": {}},
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "bodyacl"},
        Rules=[_rule("lowered", 1, b"auditfield", "LOWERCASE"),
               _rule("exactcase", 2, b"Rawcase", "NONE")],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    _shape(ctx, acl["Id"], _UUID, "the web ACL Id")
    _shape(ctx, acl["ARN"], r"arn:aws[a-z-]*:wafv2:{region}:{account}:regional/webacl/"
           + re.escape(acl_name) + "/" + re.escape(acl["Id"]), "the web ACL ARN")

    def _drop_acl():
        token = waf.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=acl["Id"])["LockToken"]
        waf.delete_web_acl(Name=acl_name, Scope="REGIONAL", Id=acl["Id"], LockToken=token)

    ctx.on_cleanup(_teardown(lambda: _backoff(_drop_acl, "WAFAssociatedItemException"),
                             "WAFNonexistentItemException"))
    _backoff(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=api_arn),
             "WAFUnavailableEntityException")
    ctx.on_cleanup(_teardown(lambda: waf.disassociate_web_acl(ResourceArn=api_arn),
                             "WAFNonexistentItemException"))

    # The association propagates unevenly, so a blocked alias may still answer 200 for a while.
    # The joint state (every blocked alias refused, every allowed one resolved) must hold for
    # three consecutive rounds. The allowed neighbours (the untransformed rule is case-sensitive;
    # a query naming neither needle passes both rules) must resolve in every round.
    streak, last = 0, None
    deadline = time.monotonic() + 300.0
    while streak < 3:
        last = {a: _query(ctx, url, key, a) for a in ("auditfield", "AuditField", "Rawcase")}
        for alias in ("rawcase", "plain"):
            got = _query(ctx, url, key, alias)
            assert got == (200, {"data": {alias: marker}}), f"alias {alias!r} answered {got!r}"
        if all(status == 403 for status, _ in last.values()):
            streak += 1
        else:
            streak = 0
            assert time.monotonic() < deadline, f"blocked aliases not held refused: {last!r}"
        time.sleep(2)
    for alias, (_, body) in last.items():
        types = [e.get("errorType") for e in (body or {}).get("errors", [])]
        assert (types, "data" in (body or {})) == (["WAFForbiddenException"], False), (
            f"alias {alias!r} refused with {body!r}")
    held = waf.get_web_acl_for_resource(ResourceArn=api_arn)["WebACL"]["ARN"]
    assert held == acl["ARN"], f"the API is held by {held!r}, not the created ACL"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
