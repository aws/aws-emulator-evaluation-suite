"""direct-lambda-resolver-max-batch-size-sends-context-list."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-lambda-resolver-max-batch-size-sends-context-list"
GROUP = "direct-lambda-batching"
SERVICES = ["appsync", "lambda"]

# The function reports the shape it was handed: a list (and its length) or a single context.
_FUNCTION_SOURCE = """
def _describe(item, shape):
    info = item["info"]
    present = ",".join(k for k in ("arguments", "source", "info") if k in item)
    return f"{shape}|{info['parentTypeName']}.{info['fieldName']}|{item['source']['sku']}|{present}"


def handler(event, context):
    if isinstance(event, list):
        return [_describe(item, f"list{len(event)}") for item in event]
    return _describe(event, "one")
"""

_SCHEMA = """
type Part { sku: ID! label: String }
type Query { parts: [Part] }
schema { query: Query }
"""

_PARTS_CODE = """
export function request(ctx) {
  return { payload: ["k-7", "m-3", "t-9"].map((sku) => ({ sku })) };
}
export function response(ctx) {
  return ctx.result;
}
"""

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_SKUS = ["k-7", "m-3", "t-9"]
_QUERY = {"query": "query { parts { sku label } }"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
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


def _tls(verify) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str) -> tuple[int, dict]:
    target, extra = ctx.endpoint_route(url)
    request = urllib.request.Request(
        target, data=json.dumps(_QUERY).encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _labels(ctx, url: str, key: str, expected: list[str]) -> dict:
    """Query until the labels equal ``expected``: a new key, role grant or resolver setting
    reaches the endpoint after its call returns."""
    status, body = 0, {}
    for attempt in range(15):
        status, body = _graphql(ctx, url, key)
        parts = (body.get("data") or {}).get("parts") if status == 200 else None
        if parts and [p.get("label") for p in parts] == expected:
            return body
        if (ctx.time_left() or 600) < 60:
            break
        time.sleep(min(1 + attempt, 6))
    raise AssertionError(f"labels never became {expected!r}; last answer {status}: {body!r}")


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while Lambda cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_FUNCTION_SOURCE)},
                Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9 or (ctx.time_left() or 600) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A direct Lambda resolver with maxBatchSize above 0 hands its function one list of context
    objects for sibling fields, and with maxBatchSize 0 one context object per field.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": None}, "Action": "sts:AssumeRole"}]}

    fn_role = ctx.unique_name("sim2real-xsvc-batchfn-")
    trust["Statement"][0]["Principal"]["Service"] = "lambda.amazonaws.com"
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-batchfn-")
    fn_arn = _create_function(ctx, lam, fn_name, fn_role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ds_role = ctx.unique_name("sim2real-xsvc-batchds-")
    trust["Statement"][0]["Principal"]["Service"] = "appsync.amazonaws.com"
    ds_role_arn = iam.create_role(
        RoleName=ds_role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ds_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=ds_role, PolicyName="invoke-one-function",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=ds_role, PolicyName="invoke-one-function"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-batch-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    until = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 600) - 60))
    while True:
        schema = appsync.get_schema_creation_status(apiId=api_id)
        if schema["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE") or time.monotonic() > until:
            break
        time.sleep(2)
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"

    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="parts",
                            dataSourceName="local", runtime=_JS, code=_PARTS_CODE)
    appsync.create_data_source(
        apiId=api_id, name="labeller", type="AWS_LAMBDA", serviceRoleArn=ds_role_arn,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    created = appsync.create_resolver(apiId=api_id, typeName="Part", fieldName="label",
                                      dataSourceName="labeller", maxBatchSize=5)["resolver"]
    assert "requestMappingTemplate" not in created and "code" not in created, (
        f"the direct resolver was stored with a template or code: {created!r}"
    )

    url = api["uris"]["GRAPHQL"]
    batched = [f"list3|Part.label|{sku}|arguments,source,info" for sku in _SKUS]
    body = _labels(ctx, url, key, batched)
    assert [p["sku"] for p in body["data"]["parts"]] == _SKUS, (
        f"the parent list came back as {body!r}"
    )
    assert "errors" not in body, f"the batched query also reported errors: {body!r}"

    appsync.update_resolver(apiId=api_id, typeName="Part", fieldName="label",
                            dataSourceName="labeller", maxBatchSize=0)
    single = [f"one|Part.label|{sku}|arguments,source,info" for sku in _SKUS]
    body = _labels(ctx, url, key, single)
    assert "errors" not in body, f"the unbatched query also reported errors: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
