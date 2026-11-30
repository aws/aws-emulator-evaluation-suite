"""event-invocation-returns-null-and-function-runs-later."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invocation-returns-null-and-function-runs-later"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# The function records each call by tagging itself with the key and token AppSync passed it.
_HANDLER = """
import boto3

def handler(event, context):
    arn = context.invoked_function_arn
    boto3.client("lambda").tag_resource(Resource=arn, Tags={event["key"]: event["token"]})
    return {"reply": "returned-by-function"}
"""

_SDL = """
type Query { waitFor(token: String!): String fireAndForget(token: String!): String }
schema { query: Query }
"""

_SYNC_CODE = """
export function request(ctx) {
  return { operation: 'Invoke', payload: { key: 'seen-sync', token: ctx.args.token } };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result ? ctx.result.reply : null;
}
"""

_EVENT_CODE = """
export function request(ctx) {
  return { operation: 'Invoke', invocationType: 'Event',
           payload: { key: 'seen-event', token: ctx.args.token } };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result ? ctx.result.reply : null;
}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(2)


def _package(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _wait_for(probe, what, budget_s=120.0):
    """Poll ``probe`` until truthy and return it; raise naming ``what`` and the last value seen."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"{what} not observed in {budget_s}s; last value {last!r}")


def _service_role(ctx, iam, principal, label, action, resource):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                            "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="allow", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="allow"),
                             "NoSuchEntity"))
    return arn


def _ask(ctx, uri, key, field, token):
    url, extra = ctx.endpoint_route(uri)
    query = f'query {{ {field}(token: "{token}") }}'
    resp = requests.post(url, json={"query": query}, timeout=40, verify=ctx.http_verify,
                         headers={"x-api-key": key, **extra})
    assert resp.status_code == 200, f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda resolver with invocationType Event answers the client null instead of the
    function's return value, and the function still runs with the resolver's payload; the same
    data source invoked RequestResponse returns the function's value.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-evt-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    exec_arn = _service_role(ctx, iam, "lambda.amazonaws.com", "fn", "lambda:TagResource", fn_arn)
    ds_arn = _service_role(ctx, iam, "appsync.amazonaws.com", "ds", "lambda:InvokeFunction", fn_arn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=exec_arn,
                Code={"ZipFile": _package(_HANDLER)}, Timeout=15, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # the new execution role is not assumable yet
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = svc.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-evt-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _wait_for(lambda: svc.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS",
              "schema creation SUCCESS")
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    svc.create_data_source(apiId=api_id, name="fn_source", type="AWS_LAMBDA",
                           serviceRoleArn=ds_arn, lambdaConfig={"lambdaFunctionArn": fn_arn})
    for field, code in (("waitFor", _SYNC_CODE), ("fireAndForget", _EVENT_CODE)):
        svc.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName="fn_source", code=code,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})

    uri = api["uris"]["GRAPHQL"]
    sync_token = uuid.uuid4().hex

    def sync_answer():
        out = _ask(ctx, uri, key, "waitFor", sync_token)
        return out if (out.get("data") or {}).get("waitFor") else None

    # Retried only until the service role and the execution role are usable.
    sync = _wait_for(sync_answer, "the RequestResponse field returning the function's value")
    assert sync == {"data": {"waitFor": "returned-by-function"}}, (
        f"the RequestResponse field answered {sync!r}"
    )
    sync_tags = lam.list_tags(Resource=fn_arn)["Tags"]
    assert sync_tags.get("seen-sync") == sync_token, (
        f"after the RequestResponse answer the function's tags were {sync_tags!r}"
    )

    event_token = uuid.uuid4().hex
    fired = _ask(ctx, uri, key, "fireAndForget", event_token)
    assert fired == {"data": {"fireAndForget": None}}, (
        f"the Event field answered {fired!r}, expected null data and no errors"
    )

    def event_seen():
        current = lam.list_tags(Resource=fn_arn)["Tags"]
        return current if current.get("seen-event") == event_token else None

    after = _wait_for(event_seen, "the Event invocation tagging the function with its token")
    assert after.get("seen-sync") == sync_token, (
        f"the Event invocation changed the RequestResponse token: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
