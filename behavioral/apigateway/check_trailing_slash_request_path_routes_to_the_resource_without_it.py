"""trailing-slash-request-path-routes-to-the-resource-without-it."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trailing-slash-request-path-routes-to-the-resource-without-it"
GROUP = "routing"
SERVICES = ["apigateway"]

_STAGE = "beta"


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


def _fetch(ctx, url):
    """GET ``url``; (status, body), or (None, error text) when nothing answered."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=30,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _first_served(ctx, url, want_body):
    """Poll ``url`` until it answers 200 with ``want_body``; a new stage serves asynchronously."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, body = _fetch(ctx, url)
        if status == 200 and body == want_body:
            return
        if (status is not None and status >= 500) or time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never served {want_body!r}; last answer {status!r}: {body[:300]!r}"
            )
        time.sleep(1.0)


def _mock_get(ag, api_id, resource_id, template):
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": template})


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A request path ending in '/' is served by the resource whose path lacks it, for a literal
    and a nested resource alike, and the method sees the resource path without the slash.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-slash-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id was {api_id!r}"
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"]
                   if r["path"] == "/")
    assert re.fullmatch(r"[a-z0-9]{10}", root_id), f"root resource id was {root_id!r}"
    shelf_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="shelf")["id"]
    book_id = ag.create_resource(restApiId=api_id, parentId=shelf_id, pathPart="book")["id"]
    for resource_id in (shelf_id, book_id):
        assert re.fullmatch(r"[a-z0-9]{6}", resource_id), f"resource id was {resource_id!r}"
    template = '{"at": "$context.resourcePath"}'
    _mock_get(ag, api_id, shelf_id, template)
    _mock_get(ag, api_id, book_id, template)
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    base = ctx.api_url(api_id, _STAGE)
    _first_served(ctx, f"{base}/shelf", '{"at": "/shelf"}')
    _first_served(ctx, f"{base}/shelf/book", '{"at": "/shelf/book"}')

    for path, want in (("/shelf/", '{"at": "/shelf"}'), ("/shelf/book/", '{"at": "/shelf/book"}')):
        status, body = _fetch(ctx, f"{base}{path}")
        assert (status, body) == (200, want), (
            f"GET {path} answered {status!r}: {body[:300]!r}, expected 200 {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
