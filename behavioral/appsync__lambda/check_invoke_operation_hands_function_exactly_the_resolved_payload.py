"""invoke-operation-hands-function-exactly-the-resolved-payload."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-operation-hands-function-exactly-the-resolved-payload"
GROUP = "lambda-invoke"
SERVICES = ["appsync", "lambda"]

SCHEMA = """schema { query: Query }
type Query { inspect(n: Int!, word: String!): String }
"""

# The request handler computes every payload value, so the function can only hold them if
# AppSync evaluated the handler and passed its `payload` member as the invocation event.
RESOLVER_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'Invoke',
    payload: {
      doubled: ctx.args.n * 2,
      half: ctx.args.n / 2,
      shout: ctx.args.word.toUpperCase(),
      nested: { list: [ctx.args.n, null, true], origin: 'handler' },
    },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return JSON.stringify(ctx.result);
}
"""

FUNCTION_SOURCE = """def handler(event, context):
    return {"received": event}
"""


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _ignore_missing(undo, *codes):
    """Cleanup running ``undo``; only the named not-found codes count as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _zipped(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _same_typed(got, want):
    """Equal with each scalar's JSON type matched too, so 1 is not true and 4.0 is not 4."""
    if type(got) is not type(want):
        return False
    if isinstance(want, dict):
        return set(got) == set(want) and all(_same_typed(got[k], want[k]) for k in want)
    if isinstance(want, list):
        return len(got) == len(want) and all(map(_same_typed, got, want))
    return got == want


def _floor(ctx, cap_s, floor_s=10.0):
    return max(floor_s, min(cap_s, _time_left(ctx) - 60.0))


def _role(ctx, iam, service, policy):
    """A role ``service`` may assume, with ``policy`` inline when given."""
    name = ctx.unique_name("sim2real-xsvc-ivk-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_ignore_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _graphql(ctx, uri, key, query):
    url, extra = ctx.endpoint_route(uri)
    resp = requests.post(url, json={"query": query}, timeout=40, verify=ctx.http_verify,
                         headers={"x-api-key": key, "Content-Type": "application/json", **extra})
    return resp.status_code, resp.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An Invoke resolver passes the function its request handler's evaluated payload as the
    whole event: computed values arrive typed, with no request wrapper and no resolver context.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-lambda-js.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn_name = ctx.unique_name("sim2real-xsvc-ivk-fn-")[:64]
    package = _zipped(FUNCTION_SOURCE)
    deadline = time.monotonic() + _floor(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                Handler="main.handler", Code={"ZipFile": package}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if "cannot be assumed" not in msg or time.monotonic() > deadline or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))  # a new execution role is not yet assumable
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=fn_name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    ds_role = _role(ctx, iam, "appsync.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]})

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-ivk-api-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id),
                                   "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    schema_deadline = time.monotonic() + _floor(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < schema_deadline, f"schema still {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    ds_name = ctx.unique_name("sim2real_ivk_ds_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=ds_name, type="AWS_LAMBDA",
                               serviceRoleArn=ds_role,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="inspect",
                            dataSourceName=ds_name, code=RESOLVER_CODE,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})

    word = ctx.unique_name("w").replace("-", "")
    n = 21
    query = f'query {{ inspect(n: {n}, word: "{word}") }}'
    uri = api["uris"]["GRAPHQL"]

    # The data source role is new: its first use may be refused until IAM has propagated it.
    answer_deadline = time.monotonic() + _floor(ctx, 120.0)
    for attempt in range(10):
        code, body = _graphql(ctx, uri, key, query)
        if code == 200 and not body.get("errors"):
            break
        assert time.monotonic() < answer_deadline and attempt < 9, (
            f"the Invoke field never answered cleanly: HTTP {code} {body!r}")
        time.sleep(min(2 ** attempt, 8))

    echoed = json.loads(body["data"]["inspect"])
    assert isinstance(echoed, dict), f"the field answered {body!r}, not the function's return"
    assert set(echoed) == {"received"}, f"the function's own return was {echoed!r}"
    event = echoed["received"]
    expected = {
        "doubled": 2 * n,
        "half": n / 2,
        "shout": word.upper(),
        "nested": {"list": [n, None, True], "origin": "handler"},
    }
    assert _same_typed(event, expected), (
        f"the function received {event!r}, expected exactly the evaluated payload {expected!r} "
        "with every value's JSON type kept")

    second = ctx.unique_name("v").replace("-", "")
    code, body = _graphql(ctx, uri, key, f'query {{ inspect(n: 8, word: "{second}") }}')
    assert code == 200 and not body.get("errors"), f"second call: HTTP {code} {body!r}"
    event2 = json.loads(body["data"]["inspect"])["received"]
    expected2 = {"doubled": 16, "half": 4, "shout": second.upper(),
                 "nested": {"list": [8, None, True], "origin": "handler"}}
    assert _same_typed(event2, expected2), (
        f"a second call's event was {event2!r}; each call must carry its own evaluated payload "
        f"{expected2!r} with every value's JSON type kept")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
