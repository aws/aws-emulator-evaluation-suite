"""resource-policy-update-takes-effect-only-after-redeploy."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-update-takes-effect-only-after-redeploy"
GROUP = "resource-policy"
SERVICES = ["apigateway"]

_DENY_PREFIX = "User: anonymous is not authorized to perform: execute-api:Invoke on resource: "
_DENY_SUFFIX = " with an explicit deny in a resource-based policy"


def _drop_api(apigw, api_id):
    """DeleteRestApi admits one call per 30 s per account; a rate refusal is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"REST API still present after 8 delete attempts (id length {len(api_id)})")


def _policy(arn_base, deny_door):
    statements = [{"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
                   "Resource": f"{arn_base}/*"}]
    if deny_door:
        statements.append({"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke",
                           "Resource": f"{arn_base}/*/GET/door"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _mock_get(apigw, api_id, parent, part):
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"at": part})})


def _get(ctx, url):
    r = requests.get(url, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.headers.get("x-amzn-ErrorType"), r.text


def _await(ctx, url, want_status, what):
    deadline = time.monotonic() + 180
    while True:
        got = _get(ctx, url)
        if got[0] == want_status:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: never answered {want_status}; last {got[0]} {got[2][:200]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST API resource policy edited with UpdateRestApi is stored at once but enforced only
    after a new deployment: GET /door keeps serving until the redeploy, then answers 403 explicit
    deny, while the twin GET /hall keeps serving throughout.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-resource-policies-create-attach.html
    """
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-polredeploy-")
    api_id = apigw.create_rest_api(name=name, description="sim2real policy redeploy",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    arn_base = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
    apigw.update_rest_api(restApiId=api_id, patchOperations=[
        {"op": "replace", "path": "/policy", "value": _policy(arn_base, deny_door=False)}])
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _mock_get(apigw, api_id, root, "door")
    _mock_get(apigw, api_id, root, "hall")
    stage = "live"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    door = f"{ctx.api_url(api_id, stage)}/door"
    hall = f"{ctx.api_url(api_id, stage)}/hall"
    status, _, text = _await(ctx, door, 200, "GET /door under the allow-all policy")
    assert json.loads(text) == {"at": "door"}, f"GET /door served {text!r}"

    apigw.update_rest_api(restApiId=api_id, patchOperations=[
        {"op": "replace", "path": "/policy", "value": _policy(arn_base, deny_door=True)}])
    # GetRestApi returns the policy document with its quotes escaped.
    stored = json.loads(apigw.get_rest_api(restApiId=api_id)["policy"].replace('\\"', '"'))
    effects = sorted(s["Effect"] for s in stored["Statement"])
    assert effects == ["Allow", "Deny"], f"GetRestApi holds statements with effects {effects!r}"

    # The deployed stage still carries the policy it was deployed with.
    before = [_get(ctx, door) for _ in range(3)]
    assert before == [(200, None, json.dumps({"at": "door"}))] * 3, (
        f"GET /door before the redeploy answered {[(s, t[:120]) for s, _, t in before]!r}; "
        f"expected 200 from the integration each time"
    )

    apigw.create_deployment(restApiId=api_id, stageName=stage)
    status, error_type, text = _await(ctx, door, 403, "GET /door after the redeploy")
    message = json.loads(text).get("Message", "")
    # The resource ARN is compared field by field; its account field is left out of the compare.
    head, _, arn = message.partition("arn:aws:execute-api:")
    region, _, rest = arn.partition(":")
    rest = rest.partition(":")[2].replace(api_id, "<api>", 1)
    got = (status, error_type, head, region, rest)
    want = (403, "AccessDeniedException", _DENY_PREFIX, ctx.region,
            f"<api>/{stage}/GET/door{_DENY_SUFFIX}")
    assert got == want, f"GET /door after the redeploy answered {got!r}; expected {want!r}"
    assert '"door"' not in text, "the denied request reached the integration"
    twin = _get(ctx, hall)
    assert twin == (200, None, json.dumps({"at": "hall"})), (
        f"the twin GET /hall answered {twin[0]} {twin[2][:200]!r} after the redeploy"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
