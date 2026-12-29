"""second-braced-path-part-under-one-parent-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-braced-path-part-under-one-parent-rejected"
GROUP = "resources"
SERVICES = ["apigateway"]

_STAGE = "live"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; it returns quietly only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, body) of a GET; status None when no answer came back."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except OSError:
        return None, ""


def _paths(ag, api_id: str) -> set[str]:
    out: set[str] = set()
    for page in ag.get_paginator("get_resources").paginate(restApiId=api_id):
        out |= {r["path"] for r in page["items"]}
    return out


def _echo_get(ag, api_id: str, resource_id: str, template: str) -> None:
    """GET on ``resource_id`` answering 200 with ``template`` rendered over a MOCK integration."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": template})


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """One parent holds at most one braced path part: a second one is refused with
    BadRequestException, the first binds each distinct segment it is sent, and the name is free
    once it goes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-brace-sib-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API listed {len(roots)} root resources"
    shelf = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="shelf")["id"]
    book = ag.create_resource(restApiId=api_id, parentId=shelf, pathPart="{bookId}")
    assert book["path"] == "/shelf/{bookId}", f"the braced child read path {book['path']!r}"

    code, message = _refusal(
        lambda: ag.create_resource(restApiId=api_id, parentId=shelf, pathPart="{title}")
    )
    assert (code, message) == (
        "BadRequestException",
        "A sibling ({bookId}) of this resource already has a variable path part -- only one is allowed",
    ), f"a second braced sibling answered {code}: {message!r}"
    before = {"/", "/shelf", "/shelf/{bookId}"}
    listed = _paths(ag, api_id)
    assert listed == before, f"after the refusal GetResources lists {sorted(listed)!r}"

    # Legal neighbours: a literal sibling, and a braced part one level deeper, are both accepted.
    latest = ag.create_resource(restApiId=api_id, parentId=shelf, pathPart="latest")
    nested = ag.create_resource(restApiId=api_id, parentId=book["id"], pathPart="{title}")
    assert (latest["path"], nested["path"]) == ("/shelf/latest", "/shelf/{bookId}/{title}"), (
        f"the neighbours read paths {latest['path']!r} and {nested['path']!r}"
    )

    _echo_get(ag, api_id, book["id"], '{"bookId": "$input.params(\'bookId\')"}')
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/shelf"

    left = ctx.time_left()
    deadline = time.monotonic() + (150.0 if left is None else max(10.0, min(150.0, left - 90.0)))
    while True:
        status, body = _fetch(ctx, f"{base}/moby")
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, json.loads(body) if status == 200 else body) == (200, {"bookId": "moby"}), (
        f"GET /shelf/moby answered {status} {body[:200]!r}, expected the {{bookId}} binding"
    )
    # A second, distinct segment binds its own value: the braced part is not pinned to one literal.
    status, body = _fetch(ctx, f"{base}/dune")
    assert (status, json.loads(body) if status == 200 else body) == (200, {"bookId": "dune"}), (
        f"GET /shelf/dune answered {status} {body[:200]!r}, expected the {{bookId}} binding"
    )

    # Restore: with the first braced part deleted, the refused name is accepted at the same parent.
    ag.delete_resource(restApiId=api_id, resourceId=book["id"])
    title = ag.create_resource(restApiId=api_id, parentId=shelf, pathPart="{title}")
    assert title["path"] == "/shelf/{title}", f"the re-sent braced part read path {title['path']!r}"
    after = {"/", "/shelf", "/shelf/latest", "/shelf/{title}"}
    seen = _paths(ag, api_id)
    assert seen == after, f"after the restore GetResources lists {sorted(seen)!r}, expected {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
