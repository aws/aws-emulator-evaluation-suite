"""appsync-bedrock-request-without-operation-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-bedrock-request-without-operation-rejected"
GROUP = "request-object"
SERVICES = ["appsync", "bedrock"]

_MODEL = "amazon.nova-micro-v1:0"
_SDL = """
type Query {
  withOperation(prompt: String!): String
  withoutOperation(prompt: String!): String
}
schema { query: Query }
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _regional_profile(bedrock) -> dict:
    """The system-defined profile that routes the model within this Region's own geography."""
    pages = bedrock.get_paginator("list_inference_profiles").paginate(typeEquals="SYSTEM_DEFINED")
    found = [p for page in pages for p in page["inferenceProfileSummaries"]
             if p["inferenceProfileId"].endswith("." + _MODEL)
             and not p["inferenceProfileId"].startswith("global.")]
    assert len(found) == 1, f"expected one geographic profile for the model, found {len(found)}"
    return found[0]


def _tls(verify) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str, field: str) -> tuple[int, dict]:
    target, extra = ctx.endpoint_route(url)
    payload = {
        "query": f"query Run($p: String!) {{ {field}(prompt: $p) }}",
        "variables": {"p": "Answer with one word: yes"},
    }
    request = urllib.request.Request(
        target, data=json.dumps(payload).encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _code(profile_id: str, include_operation: bool) -> str:
    operation = "    operation: 'InvokeModel',\n" if include_operation else ""
    return (
        "export function request(ctx) {\n"
        "  return {\n"
        f"{operation}"
        f"    modelId: '{profile_id}',\n"
        "    body: {\n"
        "      messages: [{ role: 'user', content: [{ text: ctx.args.prompt }] }],\n"
        "      inferenceConfig: { maxTokens: 8 },\n"
        "    },\n"
        "  };\n"
        "}\n"
        "export function response(ctx) {\n"
        "  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }\n"
        "  return JSON.stringify(ctx.result);\n"
        "}\n"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AppSync Bedrock runtime request object without operation is refused at the field with
    errorType Code and the exact missing-field message, while the same request carrying
    operation InvokeModel reaches the models its inference profile routes to.
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-bedrock-js.html
    """
    appsync = ctx.client("appsync")
    bedrock = ctx.client("bedrock")
    iam = ctx.client("iam")
    profile = _regional_profile(bedrock)
    routed = [m["modelArn"] for m in profile["models"]]
    assert routed, f"the inference profile routes to no model: {profile!r}"

    role_name = ctx.unique_name("sim2real-xsvc-asop-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="invoke-one-model",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [
                profile["inferenceProfileArn"], *routed]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke-one-model"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-asop-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = {}
    for _ in range(25):
        schema = appsync.get_schema_creation_status(apiId=api_id)
        if schema["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        time.sleep(1)
    assert schema.get("status") == "SUCCESS", f"schema creation ended {schema.get('status')!r}"

    appsync.create_data_source(apiId=api_id, name="runtime", type="AMAZON_BEDROCK_RUNTIME",
                               serviceRoleArn=role_arn)
    for field, include in (("withOperation", True), ("withoutOperation", False)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="runtime",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=_code(profile["inferenceProfileId"], include),
        )
    url = api["uris"]["GRAPHQL"]

    # The legal neighbour first: it proves the data source and its role reach the model.
    status, answer = 0, {}
    for attempt in range(8):
        status, answer = _graphql(ctx, url, key, "withOperation")
        kinds = [e.get("errorType") for e in answer.get("errors") or []]
        # A new role is first refused to AppSync, then to Bedrock, until IAM propagates it.
        if not kinds or not set(kinds) <= {"Unauthorized", "Bedrock:AccessDeniedException"}:
            break
        time.sleep(2 + 2 * attempt)
    assert status == 200 and not answer.get("errors"), f"the control query failed: {answer!r}"
    body = json.loads(answer["data"]["withOperation"])
    message = body["output"]["message"]
    assert message["role"] == "assistant" and message["content"][0]["text"], (
        f"the control query did not return model output: {body!r}"
    )

    status, refused = _graphql(ctx, url, key, "withoutOperation")
    assert status == 200, f"the refused field answered HTTP {status}: {refused!r}"
    assert refused.get("data") == {"withoutOperation": None}, (
        f"the field without operation resolved data {refused.get('data')!r}"
    )
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one field error, got {errors!r}"
    assert errors[0].get("path") == ["withoutOperation"], f"error path was {errors[0].get('path')!r}"
    assert errors[0].get("errorType") == "Code", f"errorType was {errors[0].get('errorType')!r}"
    expected = "Value for field '$[operation]' not found."
    assert errors[0].get("message") == expected, (
        f"expected message {expected!r}, got {errors[0].get('message')!r}"
    )

    # The refusal is per field: the control field still answers after it.
    status, again = _graphql(ctx, url, key, "withOperation")
    assert status == 200 and not again.get("errors"), f"the control failed after the refusal: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
