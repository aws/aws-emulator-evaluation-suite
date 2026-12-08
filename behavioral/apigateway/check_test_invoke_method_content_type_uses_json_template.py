"""test-invoke-method-content-type-uses-json-template."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-method-content-type-uses-json-template"
GROUP = "test-invoke"
SERVICES = ["apigateway"]

# Each request template yields a different MOCK status, so the status names the template chosen.
_TEMPLATES = {
    "application/json": '{"statusCode": 200}',
    "text/plain": '{"statusCode": 202}',
    "application/xml": '{"statusCode": 203}',
}


def _gone_ok(undo):
    """A teardown that treats NotFoundException as already deleted and backs off on throttling."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _tls(verify):
    """An SSL context for ``ctx.http_verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(url, verify, headers):
    """POST an empty JSON-ish body to ``url``; returns (status, body text)."""
    req = urllib.request.Request(url, data=b"{}", method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        raise AssertionError(f"stage URL {url} did not answer: {exc!r}") from exc


def _await_status(url, verify, headers, want, *, budget_s=150.0):
    """Poll the stage until it answers ``want``: a new deployment is served asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status, body = _post(url, verify, headers)
        except AssertionError:
            if time.monotonic() > deadline:
                raise
            status, body = None, ""
        if status == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered {want} in {budget_s}s; last {status!r} {body!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """TestInvokeMethod runs the application/json request template for a request with no
    Content-Type, with text/plain and with application/xml, while the deployed stage picks the
    text/plain and application/xml templates for those types.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-test-method.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-testinvoke-ct-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
                       passthroughBehavior="NEVER", requestTemplates=_TEMPLATES)
    for code, pattern in (("200", ""), ("202", "202"), ("203", "203")):
        ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                                    statusCode=code, selectionPattern=pattern,
                                    responseTemplates={"application/json": f'{{"via": "{code}"}}'})

    bare = ag.test_invoke_method(restApiId=api_id, resourceId=root, httpMethod="POST", body="{}")
    assert bare["status"] == 200, (
        f"a test invocation without Content-Type gave status {bare['status']!r}, expected the "
        f"application/json template's 200; body {bare.get('body')!r}"
    )
    plain = ag.test_invoke_method(restApiId=api_id, resourceId=root, httpMethod="POST", body="{}",
                                  headers={"Content-Type": "text/plain"})
    assert plain["status"] == 200, (
        f"a test invocation with Content-Type text/plain gave status {plain['status']!r}, expected "
        f"the application/json template's 200; body {plain.get('body')!r}"
    )
    xml = ag.test_invoke_method(restApiId=api_id, resourceId=root, httpMethod="POST", body="{}",
                                headers={"Content-Type": "application/xml"})
    assert xml["status"] == 200, (
        f"a test invocation with Content-Type application/xml gave status {xml['status']!r}, "
        f"expected the application/json template's 200; body {xml.get('body')!r}"
    )
    bodies = (bare.get("body"), plain.get("body"), xml.get("body"))
    assert bodies == ('{"via": "200"}',) * 3, f"test invocation bodies were {bodies!r}"

    stage = "probe"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=stage)))
    url = ctx.api_url(api_id, stage).rstrip("/") + "/"

    staged_json = _await_status(url, ctx.http_verify, {"Content-Type": "application/json"}, 200)
    assert staged_json == '{"via": "200"}', f"stage answered application/json with {staged_json!r}"
    status, staged_plain = _post(url, ctx.http_verify, {"Content-Type": "text/plain"})
    assert (status, staged_plain) == (202, '{"via": "202"}'), (
        f"stage answered text/plain with {status!r} {staged_plain!r}, expected the text/plain "
        f"template's 202"
    )
    status, staged_xml = _post(url, ctx.http_verify, {"Content-Type": "application/xml"})
    assert (status, staged_xml) == (203, '{"via": "203"}'), (
        f"stage answered application/xml with {status!r} {staged_xml!r}, expected the "
        f"application/xml template's 203"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
