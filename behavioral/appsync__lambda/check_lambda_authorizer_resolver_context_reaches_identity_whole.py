"""lambda-authorizer-resolver-context-reaches-identity-whole."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-authorizer-resolver-context-reaches-identity-whole"
GROUP = "lambda-authorization"
SERVICES = ["appsync", "lambda"]

# Admits "member-<id>" tokens and derives every resolverContext value from the token, so each
# caller's context is distinct and could not have been produced without the function running.
_AUTHORIZER_SOURCE = """
def handler(event, context):
    token = event.get("authorizationToken") or ""
    if not token.startswith("member-"):
        return {"isAuthorized": False, "ttlOverride": 0}
    ident = token[len("member-"):]
    return {
        "isAuthorized": True,
        "ttlOverride": 0,
        "resolverContext": {
            "member": ident,
            "mirror": ident[::-1],
            "plan": "tier " + ident[:4],
            "quoted": 'say "' + ident[-3:] + '" {ok}',
        },
    }
"""

_SCHEMA = """
type Query { whoami: String }
schema { query: Query }
"""

_RESOLVER = """
export function request(ctx) { return { payload: null }; }
export function response(ctx) { return JSON.stringify(ctx.identity.resolverContext); }
"""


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


def _context_for(ident: str) -> dict:
    return {
        "member": ident,
        "mirror": ident[::-1],
        "plan": "tier " + ident[:4],
        "quoted": 'say "' + ident[-3:] + '" {ok}',
    }


def _ask(ctx, url, token):
    resp = requests.post(url, json={"query": "query { whoami }"},
                         headers={"Authorization": token}, timeout=40, verify=ctx.http_verify)
    return resp.status_code, resp.json()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under AWS_LAMBDA authorization, ctx.identity.resolverContext is exactly the map the
    authorizer returned for that request: every key, every value, and nothing else.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-authz-")[:64]

    role_name = ctx.unique_name("sim2real-xsvc-authz-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_AUTHORIZER_SOURCE)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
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

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-authz-"), authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    limit = _deadline(ctx, 120)
    status = appsync.get_schema_creation_status(apiId=api_id)
    while status["status"] not in ("SUCCESS", "FAILED") and time.monotonic() < limit:
        time.sleep(2)
        status = appsync.get_schema_creation_status(apiId=api_id)
    assert status["status"] == "SUCCESS", f"schema creation ended as {status!r}"

    source = appsync.create_data_source(apiId=api_id, name="nothing", type="NONE")
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="whoami",
                            dataSourceName=source["dataSource"]["name"], code=_RESOLVER,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    first_id = uuid.uuid4().hex
    code, body = None, None
    warm_limit = _deadline(ctx, 150)
    for attempt in range(10):
        code, body = _ask(ctx, url, f"member-{first_id}")
        if code == 200 and (body.get("data") or {}).get("whoami"):
            break
        # The resource policy that lets AppSync call the authorizer can take seconds to apply.
        if attempt == 9 or time.monotonic() > warm_limit:
            break
        time.sleep(min(2 ** attempt, 15))
    assert code == 200 and not body.get("errors"), f"the admitted caller got {code}: {body!r}"
    first = json.loads(body["data"]["whoami"])
    assert first == _context_for(first_id), (
        f"resolverContext seen by the resolver was {first!r}, the authorizer returned "
        f"{_context_for(first_id)!r}"
    )

    second_id = uuid.uuid4().hex
    code, body = _ask(ctx, url, f"member-{second_id}")
    assert code == 200 and not body.get("errors"), f"the second caller got {code}: {body!r}"
    second = json.loads(body["data"]["whoami"])
    assert second == _context_for(second_id), (
        f"the second caller's resolverContext was {second!r}, the authorizer returned "
        f"{_context_for(second_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
