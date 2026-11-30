"""lambda-resolver-request-payload-is-the-function-event."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-resolver-request-payload-is-the-function-event"
GROUP = "lambda-data-source"
SERVICES = ["appsync", "lambda"]

# Hands back, as a JSON string, exactly the event Lambda delivered to it.
_MIRROR = """
import json

def handler(event, context):
    return json.dumps(event, sort_keys=True)
"""

_SCHEMA = """
type Query {
  templateObject(word: String!, count: Int!): String
  templateScalar(word: String!): String
  codeObject(word: String!): String
}
schema { query: Query }
"""

_OBJECT_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Invoke",
  "payload": {"field": "templateObject", "arguments": $util.toJson($ctx.arguments)}
}"""

_SCALAR_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Invoke",
  "payload": $util.toJson($ctx.arguments.word)
}"""

_CODE = """
export function request(ctx) {
  return { operation: 'Invoke', payload: { via: 'code', word: ctx.args.word } };
}
export function response(ctx) {
  return ctx.result;
}
"""


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _zip(source):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return raw.getvalue()


def _until(ctx, probe, what, attempts=30):
    """Return the first truthy ``probe()``, bounded by attempts and the budget; raise otherwise."""
    stop = time.monotonic() + max(15.0, _time_left(ctx) - 90.0)
    last = None
    for _ in range(attempts):
        last = probe()
        if last:
            return last
        if time.monotonic() >= stop:
            break
        time.sleep(2)
    raise AssertionError(f"{what}: not reached, last value {last!r}")


def _role(ctx, iam, service, statements):
    name = ctx.unique_name("sim2real-xsvc-mirror-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        doc = {"Version": "2012-10-17", "Statement": statements}
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _query(ctx, url, key, text):
    target, route = ctx.endpoint_route(url)
    answer = requests.post(target, json={"query": text}, timeout=30, verify=ctx.http_verify,
                           headers={"x-api-key": key, **route})
    assert answer.status_code == 200, f"{text!r} answered HTTP {answer.status_code}"
    return answer.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda resolver's function receives the resolved request's payload as its event, whether
    the payload is an object or a bare string and whether a template or code built it; the
    version and operation fields of the request do not reach the function.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-mirror-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", [])
    ds_role = _role(ctx, iam, "appsync.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Handler="main.handler",
                                Role=exec_role, Code={"ZipFile": _zip(_MIRROR)}, Timeout=10,
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = svc.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-mirror-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _until(ctx, lambda: svc.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS",
           "the schema reaching SUCCESS")
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    svc.create_data_source(apiId=api_id, name="mirror", type="AWS_LAMBDA",
                           serviceRoleArn=ds_role, lambdaConfig={"lambdaFunctionArn": fn_arn})
    for field, template in (("templateObject", _OBJECT_TEMPLATE),
                            ("templateScalar", _SCALAR_TEMPLATE)):
        svc.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName="mirror", requestMappingTemplate=template,
                            responseMappingTemplate="$util.toJson($ctx.result)")
    svc.create_resolver(apiId=api_id, typeName="Query", fieldName="codeObject",
                        dataSourceName="mirror", code=_CODE,
                        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = api["uris"]["GRAPHQL"]

    def mirrored(text, field):
        def probe():
            out = _query(ctx, url, key, text)
            value = (out.get("data") or {}).get(field)
            return json.loads(value) if value is not None else None
        return probe

    # The first answer waits for the data source's role to become usable.
    seen = _until(ctx, mirrored('{ templateObject(word: "kiwi", count: 3) }', "templateObject"),
                  "the object-payload field answering")
    assert seen == {"field": "templateObject", "arguments": {"word": "kiwi", "count": 3}}, (
        f"the function received {seen!r} for an object payload, expected the payload alone")

    seen = _until(ctx, mirrored('{ templateScalar(word: "plum") }', "templateScalar"),
                  "the string-payload field answering")
    assert seen == "plum", f"the function received {seen!r} for a string payload, expected 'plum'"

    seen = _until(ctx, mirrored('{ codeObject(word: "fig") }', "codeObject"),
                  "the code-built payload field answering")
    assert seen == {"via": "code", "word": "fig"}, (
        f"the function received {seen!r} for a code-built payload, expected the payload alone")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
