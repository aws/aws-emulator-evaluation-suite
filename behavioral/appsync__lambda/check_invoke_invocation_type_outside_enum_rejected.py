"""invoke-invocation-type-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-invocation-type-outside-enum-rejected"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# Each call the function receives leaves a tag on the function naming the field and token.
_FUNCTION_SOURCE = """
import boto3

_client = boto3.client("lambda")


def handler(event, context):
    _client.tag_resource(Resource=context.invoked_function_arn,
                         Tags={"hit-" + event["field"]: event["token"]})
    return {"field": event["field"]}
"""

_SCHEMA = """
type Query { direct(token: String!): String later(token: String!): String odd(token: String!): String }
schema { query: Query }
"""

_RESOLVER_TEMPLATE = """
export function request(ctx) {
  return { operation: 'Invoke', invocationType: '__KIND__',
           payload: { field: '__FIELD__', token: ctx.args.token } };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result ? ctx.result.field : null;
}
"""

_ODD_KIND = "Async"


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda Invoke request whose invocationType is neither RequestResponse nor Event fails the
    field and never reaches the function, while the same resolver with Event invokes it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-kind-")[:64]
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

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-kind-"),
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
    for field, kind in (("direct", "RequestResponse"), ("later", "Event"), ("odd", _ODD_KIND)):
        code = _RESOLVER_TEMPLATE.replace("__KIND__", kind).replace("__FIELD__", field)
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="target_fn", runtime=runtime, code=code)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    answer = None
    warm_limit = _deadline(ctx, 150)
    for attempt in range(10):
        answer = _graphql(ctx, url, key, "direct", uuid.uuid4().hex)
        if (answer.get("data") or {}).get("direct") == "direct":
            break
        # The data source role becomes usable some seconds after it is created.
        if attempt == 9 or time.monotonic() > warm_limit:
            break
        time.sleep(min(2 ** attempt, 15))
    assert answer == {"data": {"direct": "direct"}}, (
        f"the RequestResponse field answered {answer!r}"
    )

    odd_token = uuid.uuid4().hex
    refused = _graphql(ctx, url, key, "odd", odd_token)
    errors = refused.get("errors") or []
    assert refused.get("data") == {"odd": None} and len(errors) == 1, (
        f"invocationType {_ODD_KIND!r} must null the field with one error: {refused!r}"
    )
    assert errors[0].get("errorType") == "Code", (
        f"the refusal's errorType was {errors[0].get('errorType')!r}: {errors[0]!r}"
    )
    assert errors[0].get("message") == f"Unsupported invocation type '{_ODD_KIND}'.", (
        f"the refusal's message was {errors[0].get('message')!r}"
    )

    later_token = uuid.uuid4().hex
    fired = _graphql(ctx, url, key, "later", later_token)
    assert fired == {"data": {"later": None}}, f"the Event field answered {fired!r}"
    start = time.monotonic()
    limit = _deadline(ctx, 120)
    while lam.list_tags(Resource=fn_arn)["Tags"].get("hit-later") != later_token:
        assert time.monotonic() < limit, "the Event invocation never reached the function"
        time.sleep(1)
    latency = time.monotonic() - start

    # Hold the absence over a window derived from the Event control's own delivery time.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    seen = []
    while True:
        odd_tag = lam.list_tags(Resource=fn_arn)["Tags"].get("hit-odd")
        if odd_tag:
            seen.append(odd_tag)
        if time.monotonic() >= window_end:
            break
        time.sleep(2)
    assert seen == [], f"the refused field still invoked the function: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
