"""head-request-on-get-only-resource-rejected-until-head-method-added."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-request-on-get-only-resource-rejected-until-head-method-added"
GROUP = "routing"
SERVICES = ["apigateway"]

_STAGE = "main"


def _delete_api(ag, api_id: str) -> None:
    """Delete the REST API, backing off while the account-wide DeleteRestApi rate refuses it."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        # poll-interval: DeleteRestApi is rate-limited per account; back off past its window
        time.sleep(min(30.0, 5.0 * 2 ** attempt))


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _request(ctx, method, url):
    """Send ``method`` to ``url``; (status, lower-cased headers, body), or None status."""
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, {}, repr(exc)


def _until(ctx, method, url, ready, what):
    """Poll ``method url`` until ``ready(status, headers, body)``; deployments serve asynchronously."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, headers, body = _request(ctx, method, url)
        if status is not None and ready(status, headers, body):
            return status, headers, body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen; last {method} answer {status!r}: {body[:300]!r}")
        time.sleep(1.0)


def _mock_method(ag, api_id, resource_id, verb, marker):
    """A MOCK ``verb`` that answers 200 with header X-Served-By set to ``marker``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                           statusCode="200",
                           responseParameters={"method.response.header.X-Served-By": True})
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200",
        responseParameters={"method.response.header.X-Served-By": f"'{marker}'"},
        responseTemplates={"application/json": '{"verb": "%s"}' % marker},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A HEAD request is not served by a resource's GET method: it is refused as an unknown route
    until a HEAD method of its own is deployed, which then answers with headers and no body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-head-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id was {api_id!r}"
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"]
                   if r["path"] == "/")
    assert re.fullmatch(r"[a-z0-9]{10}", root_id), f"root resource id was {root_id!r}"
    resource_id = ag.create_resource(restApiId=api_id, parentId=root_id,
                                     pathPart="report")["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", resource_id), f"resource id was {resource_id!r}"
    _mock_method(ag, api_id, resource_id, "GET", "get")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    url = f"{ctx.api_url(api_id, _STAGE)}/report"
    _until(ctx, "GET", url, lambda s, h, b: s == 200 and b == '{"verb": "get"}',
           "GET serving the deployed method")

    status, headers, body = _request(ctx, "HEAD", url)
    assert status == 403, f"HEAD on a GET-only resource answered {status!r}, expected 403"
    error_type = headers.get("x-amzn-errortype", "").split(":", 1)[0]
    assert error_type == "MissingAuthenticationTokenException", (
        f"HEAD on a GET-only resource got x-amzn-errortype {error_type!r}"
    )
    assert "x-served-by" not in headers, (
        f"HEAD on a GET-only resource carried the GET mapping's header {headers['x-served-by']!r}"
    )

    _mock_method(ag, api_id, resource_id, "HEAD", "head")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, headers, body = _until(ctx, "HEAD", url, lambda s, h, b: s == 200,
                                   "HEAD served once its own method is deployed")
    assert headers.get("x-served-by") == "head", (
        f"HEAD answered X-Served-By {headers.get('x-served-by')!r}, expected 'head'"
    )
    assert body == "", f"HEAD answered a body {body[:300]!r}, expected none"

    status, headers, body = _request(ctx, "GET", url)
    assert (status, headers.get("x-served-by"), body) == (200, "get", '{"verb": "get"}'), (
        f"GET after HEAD was added answered {status!r}, X-Served-By "
        f"{headers.get('x-served-by')!r}: {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
