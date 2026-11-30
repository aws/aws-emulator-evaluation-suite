"""invoke-payload-arrives-unchanged-for-request-response-and-event."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-payload-arrives-unchanged-for-request-response-and-event"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# The function keeps a base64 copy of the exact event it was handed as a tag on itself,
# one tag per mode, so a fire-and-forget call leaves evidence the check can read back.
_FUNCTION_SOURCE = """
import base64
import json

import boto3

_client = boto3.client("lambda")


def handler(event, context):
    label = event.get("mode") if isinstance(event, dict) else None
    text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    stamp = base64.b64encode(text.encode("utf-8")).decode("ascii")
    _client.tag_resource(Resource=context.invoked_function_arn, Tags={f"got-{label}": stamp})
    return {"stamp": stamp}
"""

_SCHEMA = """
type Query { askNow(token: String!): String askLater(token: String!): String }
schema { query: Query }
"""

_RESOLVER_TEMPLATE = """
export function request(ctx) {
  return {
    operation: 'Invoke',
    invocationType: '__KIND__',
    payload: {
      mode: '__MODE__', token: ctx.args.token, count: 7, ratio: 2.5,
      flags: [true, false, null], nested: { depth: { leaf: 'caf\\u00e9 \\u2713' } }, blank: {}
    }
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result ? ctx.result.stamp : null;
}
"""


def _resolver_code(kind: str, mode: str) -> str:
    return _RESOLVER_TEMPLATE.replace("__KIND__", kind).replace("__MODE__", mode)


def _expected(mode: str, token: str) -> dict:
    return {
        "mode": mode, "token": token, "count": 7, "ratio": 2.5,
        "flags": [True, False, None], "nested": {"depth": {"leaf": "café ✓"}},
        "blank": {},
    }


def _teardown(undo, *not_found):
    """Run ``undo()``; return only on the resource's own not-found codes, raise otherwise."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return buf.getvalue()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    room = cap_s if left is None else max(5.0, min(cap_s, left - 45.0))
    return time.monotonic() + room


def _decode(stamp: str) -> str:
    return base64.b64decode(stamp).decode("utf-8")


def _canonical(value) -> str:
    """Serialize as the function does, so 7 vs 7.0 and true vs 1 compare unequal."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _make_role(ctx, iam, service, label, action, resource):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _graphql(ctx, url, key, field, token):
    body = {"query": f'query {{ {field}(token: "{token}") }}'}
    resp = requests.post(url, json=body, headers={"x-api-key": key}, timeout=40,
                         verify=ctx.http_verify)
    assert resp.status_code == 200, f"{field} gave HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda Invoke resolver hands the function exactly the payload it built, typed values and
    nesting intact, whether invocationType is RequestResponse or Event.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-pay-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    run_role = _make_role(ctx, iam, "lambda.amazonaws.com", "run", "lambda:TagResource", fn_arn)
    ds_role = _make_role(ctx, iam, "appsync.amazonaws.com", "ds", "lambda:InvokeFunction", fn_arn)

    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="index.handler",
                                Role=run_role, Code={"ZipFile": _zip(_FUNCTION_SOURCE)},
                                Timeout=20, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-pay-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    limit = _deadline(ctx, 120)
    status = appsync.get_schema_creation_status(apiId=api_id)
    while status["status"] not in ("SUCCESS", "FAILED") and time.monotonic() < limit:
        time.sleep(2)
        status = appsync.get_schema_creation_status(apiId=api_id)
    assert status["status"] == "SUCCESS", f"schema creation ended as {status!r}"

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="target_fn", type="AWS_LAMBDA",
                               serviceRoleArn=ds_role, lambdaConfig={"lambdaFunctionArn": fn_arn})
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="askNow",
                            dataSourceName="target_fn", runtime=runtime,
                            code=_resolver_code("RequestResponse", "sync"))
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="askLater",
                            dataSourceName="target_fn", runtime=runtime,
                            code=_resolver_code("Event", "async"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    sync_token = uuid.uuid4().hex
    answer = None
    warm_limit = _deadline(ctx, 150)
    for attempt in range(10):
        answer = _graphql(ctx, url, key, "askNow", sync_token)
        if (answer.get("data") or {}).get("askNow"):
            break
        # The data source role becomes usable some seconds after it is created.
        if attempt == 9 or time.monotonic() > warm_limit:
            break
        time.sleep(min(2 ** attempt, 15))
    stamp = (answer.get("data") or {}).get("askNow")
    assert stamp and not answer.get("errors"), f"the RequestResponse field answered {answer!r}"
    want_sync = _canonical(_expected("sync", sync_token))
    assert _decode(stamp) == want_sync, (
        f"the RequestResponse invocation received {_decode(stamp)!r}, expected {want_sync!r}"
    )
    sync_tag = lam.list_tags(Resource=fn_arn)["Tags"].get("got-sync")
    assert sync_tag == stamp, (
        f"the function's own record of the RequestResponse event differs from its reply: "
        f"{sync_tag!r} vs {stamp!r}"
    )

    async_token = uuid.uuid4().hex
    fired = _graphql(ctx, url, key, "askLater", async_token)
    assert fired == {"data": {"askLater": None}}, f"the Event field answered {fired!r}"

    want = _canonical(_expected("async", async_token))
    limit = _deadline(ctx, 120)
    seen = None
    while True:
        recorded = lam.list_tags(Resource=fn_arn)["Tags"].get("got-async")
        seen = _decode(recorded) if recorded else None
        if (seen and async_token in seen) or time.monotonic() > limit:
            break
        time.sleep(2)
    assert seen == want, f"the Event invocation received {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
