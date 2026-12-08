"""create-rest-api-root-resource-serves-the-stage-root."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.awsrequest import AWSRequest
from botocore.auth import SigV4Auth
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rest-api-root-resource-serves-the-stage-root"
GROUP = "resources"
SERVICES = ["apigateway"]

_ECHO = '{"resourceId": "$context.resourceId", "resourcePath": "$context.resourcePath"}'


def _drop_api(apigw, api_id):
    """Delete the REST API, backing off while the account-level delete rate refuses it."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _signed_get(ctx, url):
    """(status, body) of a SigV4-signed (execute-api) GET of ``url`` with the run's credentials."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run carried no credentials to sign with"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(raw, timeout=15) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A new REST API already holds its root resource: the one resource listed is "/" under the
    rootResourceId CreateRestApi returned, and a request to the bare stage URL resolves to it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateRestApi.html
    """
    apigw = ctx.client("apigateway")
    created = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-root-"),
        description="sim2real root resource",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))
    root_id = created.get("rootResourceId")
    assert root_id, f"CreateRestApi returned no rootResourceId: keys {sorted(created)!r}"

    pages = apigw.get_paginator("get_resources").paginate(restApiId=api_id)
    resources = [r for p in pages for r in p["items"]]
    assert [(r["id"], r["path"], r.get("parentId")) for r in resources] == [(root_id, "/", None)], (
        f"a new API lists {[(r['path'], r['id'] == root_id, r.get('parentId')) for r in resources]!r}"
        " (path, is rootResourceId, parentId); expected only the root '/' with no parent"
    )
    root = apigw.get_resource(restApiId=api_id, resourceId=root_id)
    assert root["path"] == "/" and "pathPart" not in root, (
        f"GetResource of rootResourceId gave path {root.get('path')!r}, "
        f"pathPart {root.get('pathPart')!r}"
    )

    apigw.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _ECHO})
    stage = "probe"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    url = ctx.api_url(api_id, stage).rstrip("/") + "/"
    # A new stage can answer 403 or 404 briefly while the deployment propagates.
    deadline = time.monotonic() + 90
    while True:
        status, body = _signed_get(ctx, url)
        if status == 200 or status not in (403, 404) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == 200, f"the signed GET of the stage root answered {status}: {body[:200]!r}"
    served = json.loads(body)
    assert served == {"resourceId": root_id, "resourcePath": "/"}, (
        f"the stage root resolved to resourcePath {served.get('resourcePath')!r}, "
        f"resourceId is rootResourceId: {served.get('resourceId') == root_id}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
