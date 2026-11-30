"""vtl-lambda-request-invokes-function-with-payload-value-only."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-lambda-request-invokes-function-with-payload-value-only"
GROUP = "lambda-resolver"
SERVICES = ["appsync", "lambda"]

SDL = """schema { query: Query }
type Query {
  record(token: String!): String
  pair(token: String!): String
}
"""

# The function answers with the exact event it was handed, serialised with sorted keys.
HANDLER = '''import json


def handler(event, context):
    return json.dumps(event, sort_keys=True)
'''

RESPONSE_VTL = "$util.toJson($ctx.result)"


# One template carries every documented top-level key around an object payload; the other
# carries a list payload, which is any well-formed JSON the guide allows.
RECORD_VTL = (
    '{"version": "2018-05-29", "operation": "Invoke", "invocationType": "RequestResponse", '
    '"payload": {"field": "record", "token": $util.toJson($ctx.args.token)}}'
)
PAIR_VTL = (
    '{"version": "2018-05-29", "operation": "Invoke", '
    '"payload": ["pair", $util.toJson($ctx.args.token)]}'
)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _window(ctx, cap_s):
    """A wait of at most cap_s that always leaves the runner time for teardown."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 60.0))


def _poll(ctx, read, done, what, cap_s=180.0):
    end = time.monotonic() + _window(ctx, cap_s)
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last observation {got!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _with_new_role(ctx, call, retry_code):
    """Retry a call a brand-new IAM role is not yet usable for; IAM reports no readiness."""
    end = time.monotonic() + _window(ctx, 120.0)
    pause = 2.0
    for _ in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(16.0, pause * 2)
    return call()


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _role(ctx, iam, principal, statements=None):
    name = ctx.unique_name("sim2real-xsvc-apv-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if not statements:
        return arn
    iam.put_role_policy(
        RoleName=name, PolicyName="grant",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda resolver's 2018-05-29 request template hands the function the resolved payload
    value alone, object or list, without the version, operation or invocationType keys.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    svc = ctx.client("appsync")

    fn_name = ctx.unique_name("sim2real-xsvc-apv-fn-")
    exec_role = _role(ctx, iam, "lambda.amazonaws.com")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _with_new_role(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=exec_role, Handler="index.handler",
        Code={"ZipFile": _zip(HANDLER)}, Timeout=20, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ds_role = _role(ctx, iam, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ])

    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-apv-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=SDL.encode())
    schema = _poll(ctx, lambda: svc.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation", 120.0)
    assert schema == "SUCCESS", f"schema creation ended {schema!r}, expected 'SUCCESS'"
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    svc.create_data_source(apiId=api_id, name="fn", type="AWS_LAMBDA", serviceRoleArn=ds_role,
                           lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_teardown(lambda: svc.delete_data_source(apiId=api_id, name="fn"),
                             "NotFoundException"))
    for field, template in (("record", RECORD_VTL), ("pair", PAIR_VTL)):
        svc.create_resolver(apiId=api_id, typeName="Query", fieldName=field, dataSourceName="fn",
                            requestMappingTemplate=template,
                            responseMappingTemplate=RESPONSE_VTL)
        ctx.on_cleanup(_teardown(
            lambda f=field: svc.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def received(field, token):
        resp = requests.post(url, json={"query": f'{{ {field}(token: "{token}") }}'},
                             headers={"x-api-key": key}, timeout=40, verify=ctx.http_verify)
        assert resp.status_code == 200, (
            f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}")
        return resp.json()

    # The service role's invoke grant needs a moment to take effect before the first answer.
    token = uuid.uuid4().hex[:12]
    body = _poll(ctx, lambda: received("record", token),
                 lambda b: (b.get("data") or {}).get("record") is not None,
                 "the object-payload resolver answering", 240.0)
    assert not body.get("errors"), f"the object-payload query returned errors: {body!r}"
    event = json.loads(body["data"]["record"])
    assert event == {"field": "record", "token": token}, (
        f"the function must receive exactly the resolved object payload "
        f"{{'field': 'record', 'token': {token!r}}}, it received {event!r}")
    leaked = sorted({"version", "operation", "invocationType"} & set(event))
    assert leaked == [], f"mapping-document keys reached the function: {leaked!r} in {event!r}"

    other = uuid.uuid4().hex[:12]
    body = received("pair", other)
    assert not body.get("errors"), f"the list-payload query returned errors: {body!r}"
    listed = json.loads(body["data"]["pair"])
    assert listed == ["pair", other], (
        f"the function must receive the resolved list payload ['pair', {other!r}] as its whole "
        f"event, it received {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
