"""test-invoke-selects-the-json-request-template-whatever-content-type-is-sent."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-selects-the-json-request-template-whatever-content-type-is-sent"
GROUP = "test-invoke"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _post_until(url: str, content_type: str, verify, want: int, *, budget_s: float = 120.0):
    """POST to ``url`` until it answers ``want``; a fresh deployment reaches its stage late."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = requests.post(url, data="ping", headers={"Content-Type": content_type},
                             timeout=15, verify=verify)
        if resp.status_code == want:
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(
                f"POST {url} as {content_type} never answered {want} in {budget_s}s; "
                f"last {resp.status_code} {resp.text!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A test invocation maps its request with the application/json template even when it sends
    text/plain, while the deployed stage picks the text/plain template for the same request.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-known-issues.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-tictype-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    # Each media type's request template makes the mock answer a different status code,
    # so the status reveals which template the request was mapped with.
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}',
                                         "text/plain": '{"statusCode": 202}'})
    for status, label, pattern in (("200", "json", None), ("202", "plain", "202")):
        ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                               statusCode=status)
        extra = {"selectionPattern": pattern} if pattern else {}
        ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                                    statusCode=status,
                                    responseTemplates={"application/json": f'{{"template": "{label}"}}'},
                                    **extra)

    stage = "live"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    url = f"{ctx.api_url(api_id, stage)}/"
    verify = ctx.http_verify

    served_plain = _post_until(url, "text/plain", verify, 202)
    assert served_plain.json() == {"template": "plain"}, (
        f"the stage mapped a text/plain request to {served_plain.text!r}, not the text/plain template"
    )
    served_json = requests.post(url, data="ping", headers={"Content-Type": "application/json"},
                                timeout=15, verify=verify)
    assert (served_json.status_code, served_json.json()) == (200, {"template": "json"}), (
        f"the stage mapped an application/json request to {served_json.status_code} {served_json.text!r}"
    )

    tested_plain = ag.test_invoke_method(restApiId=api_id, resourceId=root, httpMethod="POST",
                                         body="ping", headers={"Content-Type": "text/plain"})
    assert tested_plain["status"] == 200, (
        f"a text/plain test invocation answered {tested_plain['status']!r} "
        f"{tested_plain.get('body')!r}, not the application/json template's 200"
    )
    assert json.loads(tested_plain["body"]) == {"template": "json"}, (
        f"a text/plain test invocation returned {tested_plain['body']!r}"
    )

    tested_json = ag.test_invoke_method(restApiId=api_id, resourceId=root, httpMethod="POST",
                                        body="ping", headers={"Content-Type": "application/json"})
    assert (tested_json["status"], json.loads(tested_json["body"])) == (200, {"template": "json"}), (
        f"an application/json test invocation answered {tested_json['status']!r} {tested_json['body']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
