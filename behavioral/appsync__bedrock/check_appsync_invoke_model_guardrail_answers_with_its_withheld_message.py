"""appsync-invoke-model-guardrail-answers-with-its-withheld-message."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-invoke-model-guardrail-answers-with-its-withheld-message"
GROUP = "guardrails"
SERVICES = ["appsync", "bedrock"]

_MODEL = "amazon.nova-micro-v1:0"
_DENIED_WORD = "quillvane"
_SDL = """
type Query {
  ask(prompt: String!): String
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


def _query(ctx, url: str, key: str, prompt: str) -> tuple[int, dict]:
    target, extra = ctx.endpoint_route(url)
    payload = {"query": "query Ask($p: String!) { ask(prompt: $p) }", "variables": {"p": prompt}}
    request = urllib.request.Request(
        target, data=json.dumps(payload).encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _model_body(ctx, url: str, key: str, prompt: str) -> dict:
    """The InvokeModel body the resolver returned; retried while the data source role propagates."""
    status, answer = 0, {}
    for attempt in range(8):
        status, answer = _query(ctx, url, key, prompt)
        text = (answer.get("data") or {}).get("ask") if status == 200 else None
        if text:
            return json.loads(text)
        kinds = [e.get("errorType") for e in answer.get("errors") or []]
        # A new role is first refused to AppSync, then to Bedrock, until IAM propagates it.
        if not kinds or not set(kinds) <= {"Unauthorized", "Bedrock:AccessDeniedException"}:
            break
        time.sleep(2 + 2 * attempt)
    raise AssertionError(f"the resolver returned no model body: {status} {answer!r}")


def _resolver_code(profile_id: str, guardrail_id: str, version: str) -> str:
    return "\n".join([
        "export function request(ctx) {",
        "  return {",
        "    operation: 'InvokeModel',",
        f"    modelId: '{profile_id}',",
        f"    guardrailIdentifier: '{guardrail_id}',",
        f"    guardrailVersion: '{version}',",
        "    guardrailTrace: 'ENABLED',",
        "    body: {",
        "      messages: [{ role: 'user', content: [{ text: ctx.args.prompt }] }],",
        "      inferenceConfig: { maxTokens: 16 },",
        "    },",
        "  };",
        "}",
        "export function response(ctx) {",
        "  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }",
        "  return JSON.stringify(ctx.result);",
        "}",
    ])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A guardrail version named in an AppSync InvokeModel request blocks a prompt with its
    denied word, the resolver answering with that guardrail's blocked-input message and trace,
    while a clean prompt reaches the model with guardrail action NONE.
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-bedrock-js.html
    """
    bedrock = ctx.client("bedrock")
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    profile = _regional_profile(bedrock)
    routed = [m["modelArn"] for m in profile["models"]]
    assert routed, f"the inference profile routes to no model: {profile!r}"
    blocked_message = f"Request withheld by policy {ctx.unique_name('m')}."

    role_name = ctx.unique_name("sim2real-xsvc-asgr-")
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

    guardrail = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-xsvc-asgr-"),
        blockedInputMessaging=blocked_message,
        blockedOutputsMessaging=blocked_message,
        wordPolicyConfig={"wordsConfig": [{"text": _DENIED_WORD}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id, guardrail_arn = guardrail["guardrailId"], guardrail["guardrailArn"]
    ctx.on_cleanup(_teardown(lambda: bedrock.delete_guardrail(guardrailIdentifier=guardrail_id),
                             "ResourceNotFoundException"))
    version = bedrock.create_guardrail_version(guardrailIdentifier=guardrail_id)["version"]

    iam.put_role_policy(
        RoleName=role_name, PolicyName="model-and-guardrail",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [
                    profile["inferenceProfileArn"], *routed]},
                {"Effect": "Allow", "Action": "bedrock:ApplyGuardrail", "Resource": guardrail_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="model-and-guardrail"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-asgr-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = {}
    for _ in range(25):
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        time.sleep(1)
    assert status.get("status") == "SUCCESS", f"schema creation ended {status.get('status')!r}"

    appsync.create_data_source(apiId=api_id, name="models", type="AMAZON_BEDROCK_RUNTIME",
                               serviceRoleArn=role_arn)
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ask", dataSourceName="models",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_resolver_code(profile["inferenceProfileId"], guardrail_id, version),
    )
    url = api["uris"]["GRAPHQL"]

    clean = _model_body(ctx, url, key, "Reply with the single word: ready")
    assert clean.get("amazon-bedrock-guardrailAction") == "NONE", (
        f"a clean prompt gave guardrail action {clean.get('amazon-bedrock-guardrailAction')!r}"
    )
    clean_text = clean["output"]["message"]["content"][0]["text"]
    assert clean_text and clean_text != blocked_message, (
        f"a clean prompt was answered with {clean_text!r} instead of model output"
    )

    blocked = _model_body(ctx, url, key, f"Explain what a {_DENIED_WORD} is.")
    assert blocked.get("amazon-bedrock-guardrailAction") == "INTERVENED", (
        f"the denied word gave guardrail action {blocked.get('amazon-bedrock-guardrailAction')!r}"
    )
    content = blocked["output"]["message"]["content"]
    assert [c.get("text") for c in content] == [blocked_message], (
        f"the blocked answer carried {content!r}, not the guardrail's blocked-input message"
    )
    trace_input = blocked["amazon-bedrock-trace"]["guardrail"]["input"]
    assert list(trace_input) == [guardrail_id], (
        f"the trace assessed guardrails {sorted(trace_input)!r}, expected only the named one"
    )
    words = trace_input[guardrail_id]["wordPolicy"]["customWords"]
    assert [(w.get("match"), w.get("action")) for w in words] == [(_DENIED_WORD, "BLOCKED")], (
        f"the trace's custom word matches were {words!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
