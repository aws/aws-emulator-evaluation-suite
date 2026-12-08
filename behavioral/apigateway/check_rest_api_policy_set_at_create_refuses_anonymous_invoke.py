"""rest-api-policy-set-at-create-refuses-anonymous-invoke."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-policy-set-at-create-refuses-anonymous-invoke"
GROUP = "resource-policy"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "rest-api-policy-set-at-create-refuses-anonymous-invoke"}
_PAYLOAD = {"reached": "mock"}
_DENIAL_HEAD = "User: anonymous is not authorized to perform: execute-api:Invoke on resource: "
_DENIAL_TAIL = " because no resource-based policy allows the execute-api:Invoke action"
# The denied resource is the stage method's ARN, the account masked to its last four digits.
_DENIED_ARN = re.compile(r"arn:aws:execute-api:[a-z]{2}(-[a-z]+)+-\d:\*{8}\d{4}:[a-z0-9]{10}/live/GET/probe")


def _backoff(fn, **kwargs):
    """Call fn(**kwargs), waiting out TooManyRequestsException for at most eight attempts."""
    pause = 1.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_api(ag, api_id):
    def undo() -> None:
        try:
            _backoff(ag.delete_rest_api, restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _stored_policy(ag, api_id):
    """The API's resource policy as GetRestApi reads it, or None when it carries none."""
    raw = ag.get_rest_api(restApiId=api_id).get("policy")
    if raw is None:
        return None
    # GetRestApi returns the document with each double quote backslash-escaped.
    return json.loads(raw.replace('\\"', '"'))


def _get(ctx, url):
    resp = requests.get(url, verify=ctx.http_verify, timeout=15)
    return resp.status_code, dict(resp.headers), resp.text


def _until(ctx, url, accept, what, budget_s=150.0):
    """Poll GET url until accept(answer) holds; raise with the last answer when the budget ends."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60.0, 10.0))
    while True:
        got = _get(ctx, url)
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never {what}; last answer {got[0]} {got[2][:300]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A resource policy passed to CreateRestApi is stored and enforced: allowing only the account,
    it refuses an anonymous call to a NONE method 403, and removing it lets the same call through.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html
    """
    ag = ctx.client("apigateway")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    }
    api = _backoff(ag.create_rest_api, name=ctx.unique_name("sim2real-createpol-"),
                   endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
                   policy=json.dumps(policy))
    api_id = api["id"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id has an unexpected shape ({len(api_id)} chars)"
    ctx.on_cleanup(_remove_api(ag, api_id))

    stored = _stored_policy(ag, api_id)
    assert stored is not None, "GetRestApi returned no policy for an API created with one"
    statements = stored["Statement"]
    assert len(statements) == 1, f"stored policy has {len(statements)} statements: {stored!r}"
    stmt = statements[0]
    assert (stmt["Effect"], stmt["Action"]) == ("Allow", "execute-api:Invoke"), f"stored statement {stmt!r}"
    expanded = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"
    assert stmt["Resource"] == expanded, (
        f"execute-api:/* was stored as {stmt['Resource']!r}, expected it expanded to the API's own ARN")

    res = _backoff(ag.create_resource, restApiId=api_id, parentId=api["rootResourceId"],
                   pathPart="probe")["id"]
    common = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _backoff(ag.put_method, authorizationType="NONE", **common)
    _backoff(ag.put_integration, type="MOCK",
             requestTemplates={"application/json": '{"statusCode": 200}'}, **common)
    _backoff(ag.put_method_response, statusCode="200", **common)
    _backoff(ag.put_integration_response, statusCode="200",
             responseTemplates={"application/json": json.dumps(_PAYLOAD)}, **common)
    _backoff(ag.create_deployment, restApiId=api_id, stageName="live")

    url = ctx.api_url(api_id, "live") + "/probe"

    def refused(got):
        return got[0] == 403 and "anonymous" in got[2]

    status, headers, body = _until(ctx, url, refused, "answered the resource-policy refusal")
    document = json.loads(body)
    assert list(document) == ["Message"], f"refusal body carries keys {sorted(document)!r}, expected only Message"
    message = document["Message"]
    assert message.startswith(_DENIAL_HEAD) and message.endswith(_DENIAL_TAIL), (
        f"refusal message was {message[:400]!r}")
    denied = message[len(_DENIAL_HEAD):-len(_DENIAL_TAIL)]
    assert _DENIED_ARN.fullmatch(denied), "the refusal does not name the stage method's masked ARN"
    assert headers.get("x-amzn-ErrorType") == "AccessDeniedException", (
        f"refusal x-amzn-ErrorType was {headers.get('x-amzn-ErrorType')!r}")

    _backoff(ag.update_rest_api, restApiId=api_id,
             patchOperations=[{"op": "replace", "path": "/policy", "value": ""}])
    assert _stored_policy(ag, api_id) is None, "GetRestApi still reads a policy after it was removed"
    _backoff(ag.create_deployment, restApiId=api_id, stageName="live")

    status, _, body = _until(ctx, url, lambda got: got[0] == 200, "served the call once the policy was removed")
    assert json.loads(body) == _PAYLOAD, f"after the policy was removed the stage served {body[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
