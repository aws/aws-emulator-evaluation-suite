"""lambda-authorizer-config-adds-no-statement-to-function-policy."""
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

CHECK = "lambda-authorizer-config-adds-no-statement-to-function-policy"
GROUP = "authorization"
SERVICES = ["appsync", "lambda"]

SDL = "type Query { caller: String }\nschema { query: Query }\n"

# The authorizer admits "visitor-" tokens and hands the token on to the resolver.
GUARD_SRC = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    return {"isAuthorized": token.startswith("visitor-"), "resolverContext": {"caller": token}}
"""

CALLER_JS = """export function request(ctx) {
  return { payload: ctx.identity.resolverContext.caller };
}

export function response(ctx) {
  return ctx.result;
}
"""

NO_POLICY = ("ResourceNotFoundException", "The resource you requested does not exist.")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))


def _cleanup(fn, *missing: str):
    """Teardown that raises on anything but the resource's own not-found codes."""

    def _do() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _do


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _statement_ids(lam, fn_name: str) -> list[str]:
    policy = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    return sorted(s.get("Sid", "") for s in policy.get("Statement", []))


def _ask(ctx, url: str, token: str) -> tuple[int | None, dict]:
    bundle = ctx.http_verify if isinstance(ctx.http_verify, str) else None
    tls = ssl.create_default_context(cafile=bundle)
    req = urllib.request.Request(
        url, method="POST", data=json.dumps({"query": "query Q { caller }"}).encode(),
        headers={"content-type": "application/json", "authorization": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {"raw": exc.read().decode("utf-8", "replace")}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Configuring a function as an AWS_LAMBDA authorizer through the API grants AppSync nothing
    on it: the function policy holds only the statement the owner adds, before and after use.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_LambdaAuthorizerConfig.html
    """
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-authzpol-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("guard.py", GUARD_SRC)
    fn_name = ctx.unique_name("sim2real-xsvc-authzpol-fn-")
    until, pause = _deadline(ctx, 120.0), 2.0
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="guard.handler", Code={"ZipFile": blob.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet; a new role becomes assumable shortly.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() + pause > until
            ):
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    fresh = _refusal(lambda: lam.get_policy(FunctionName=fn_name))
    assert fresh == NO_POLICY, f"a new function must start without a resource policy: {fresh!r}"

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-authzpol-"),
        authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_cleanup(lambda: appsync.delete_graphql_api(apiId=api_id),
                            "NotFoundException"))
    got = _refusal(lambda: lam.get_policy(FunctionName=fn_name))
    assert got == NO_POLICY, f"naming the function as authorizer changed its policy: {got!r}"

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    until = _deadline(ctx, 120.0)
    while True:
        built = appsync.get_schema_creation_status(apiId=api_id)
        if built["status"] in ("SUCCESS", "FAILED") or time.monotonic() > until:
            break
        time.sleep(2)
    assert built["status"] == "SUCCESS", f"the schema did not build: {built!r}"
    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    ctx.on_cleanup(_cleanup(lambda: appsync.delete_data_source(apiId=api_id, name="local"),
                            "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="caller", dataSourceName="local",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=CALLER_JS,
    )
    ctx.on_cleanup(_cleanup(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="caller"),
        "NotFoundException"))

    sid = "owner-grants-appsync"
    lam.add_permission(
        FunctionName=fn_name, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com", SourceArn=api["arn"],
    )
    ctx.on_cleanup(_cleanup(lambda: lam.remove_permission(FunctionName=fn_name, StatementId=sid),
                            "ResourceNotFoundException"))

    # The authorizer is in use once a request comes back authorized; until the new grant
    # reaches AppSync it answers 401.
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    token = ctx.unique_name("visitor-")
    until, pause, answers = _deadline(ctx, 180.0), 2.0, []
    for _ in range(10):
        status, body = _ask(ctx, url, token)
        answers.append((status, body))
        if status == 200 and not body.get("errors"):
            break
        if time.monotonic() + pause > until:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    status, body = answers[-1]
    assert status == 200 and (body.get("data") or {}).get("caller") == token, (
        f"the authorizer never served a request through the owner's grant: {answers[-3:]!r}"
    )
    assert _statement_ids(lam, fn_name) == [sid], (
        f"after serving traffic the policy must hold only the owner's statement: "
        f"{_statement_ids(lam, fn_name)!r}"
    )

    appsync.delete_graphql_api(apiId=api_id)
    gone = _refusal(lambda: appsync.get_graphql_api(apiId=api_id))
    assert gone == ("NotFoundException", "API not found."), (
        f"the deleted API must read back as not found: {gone!r}"
    )
    assert _statement_ids(lam, fn_name) == [sid], (
        f"deleting the API must leave the owner's statement alone: {_statement_ids(lam, fn_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
