"""response-template-parse-json-reads-fields-of-a-header-document."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-parse-json-reads-fields-of-a-header-document"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "vtl"
_TEMPLATE = (
    "#set($doc = $util.parseJson($input.params('x-doc')))\n"
    '{"count": $doc.count, "second": "$doc.items.get(1)", "inner": "$doc.nested.token", '
    '"size": $doc.items.size()}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fetch(ctx, url: str, doc: str, budget_s: float = 120.0) -> requests.Response:
    """The first 200 from a freshly deployed stage; a new stage can answer 403 for a short while."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = requests.get(url, headers={"x-doc": doc}, timeout=20, verify=ctx.http_verify)
        except requests.ConnectionError as exc:
            # A new API's host name can take a while to resolve.
            answer, last = None, repr(exc)
        else:
            if answer.status_code == 200:
                return answer
            last = f"{answer.status_code} {answer.text[:200]!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served {url!r}: last answer {last}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A response mapping template turns a JSON header into an object with $util.parseJson and reads
    a number, a list element, a list size and a nested key from it into the body the stage returns.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-parse-"),
        description="sim2real parseJson template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="parse")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _TEMPLATE},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE, description="sim2real parseJson")

    token = ctx.unique_name("tok-")
    doc = {"count": 7, "items": ["first", token, "third"], "nested": {"token": token[::-1]}}
    answer = _fetch(ctx, f"{ctx.api_url(api_id, _STAGE)}/parse", json.dumps(doc))
    try:
        body = json.loads(answer.text)
    except ValueError as exc:
        raise AssertionError(f"the template produced a body that is not JSON: {answer.text[:300]!r}") from exc
    expected = {"count": 7, "second": token, "inner": token[::-1], "size": 3}
    assert body == expected, f"the parsed document rendered {body!r}, expected {expected!r}"
    ctype = answer.headers.get("content-type")
    assert ctype == "application/json", f"the rendered body's content-type is {ctype!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
