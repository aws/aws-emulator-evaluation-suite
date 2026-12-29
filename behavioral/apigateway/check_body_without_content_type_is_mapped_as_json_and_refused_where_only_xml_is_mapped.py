"""body-without-content-type-is-mapped-as-json-and-refused-where-only-xml-is-mapped."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-without-content-type-is-mapped-as-json-and-refused-where-only-xml-is-mapped"
GROUP = "integration"
SERVICES = ["apigateway"]

_STAGE = "ct"
_BODY = b'{"statusCode": 202}'


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(url: str, verify, content_type: str | None):
    """POST ``_BODY`` with exactly the given Content-Type, or none at all when it is None.

    Returns (status, body), or (None, reason) when nothing answered.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=20,
                                           context=_ssl_context(verify))
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=20)
    headers = {"Content-Length": str(len(_BODY))}
    if content_type is not None:
        headers["Content-Type"] = content_type
    try:
        conn.request("POST", parts.path or "/", body=_BODY, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read().decode()
    except (OSError, http.client.HTTPException) as err:
        return None, repr(err)
    finally:
        conn.close()


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is paced per account, so a throttled delete backs off and tries again."""
    pause = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_stage(ag, api_id: str) -> None:
    try:
        ag.delete_stage(restApiId=api_id, stageName=_STAGE)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NotFoundException":
            raise


def _strict_mock(ag, api_id: str, parent: str, part: str, mapped_type: str) -> None:
    """POST /<part> on MOCK under WHEN_NO_TEMPLATES with one template, for ``mapped_type``,
    that answers 200 "templated"; a body forwarded raw would select the 202 "raw" response."""
    rid = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                       passthroughBehavior="WHEN_NO_TEMPLATES",
                       requestTemplates={mapped_type: '{"statusCode": 200}'})
    for status, pattern, label in (("200", "", "templated"), ("202", "202", "raw")):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                               statusCode=status)
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                    statusCode=status, selectionPattern=pattern,
                                    responseTemplates={"application/json": label})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage request carrying no Content-Type is handled as application/json: under
    WHEN_NO_TEMPLATES it is refused 415 where only application/xml is mapped, and the json
    template transforms it where application/json is mapped; an xml request maps on the first.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway", config=Config(retries={"mode": "standard", "max_attempts": 8}))
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-noctype-"),
                                description="sim2real absent content type",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(deleter, api_id))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _strict_mock(ag, api_id, root, "xmlonly", "application/xml")
    _strict_mock(ag, api_id, root, "jsononly", "application/json")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    ctx.on_cleanup(lambda: _drop_stage(ag, api_id))
    base = ctx.api_url(api_id, _STAGE)

    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        control = _post(f"{base}/xmlonly", ctx.http_verify, "application/xml")
        if control == (200, "templated"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the xml-mapped resource never served an xml body; last {control!r}")
        time.sleep(2)

    refused = _post(f"{base}/xmlonly", ctx.http_verify, None)
    assert refused == (415, '{"message": "Unsupported Media Type"}'), (
        f"a body with no Content-Type where only application/xml is mapped answered {refused!r}"
    )
    labelled = _post(f"{base}/xmlonly", ctx.http_verify, "application/json")
    assert labelled == refused, (
        f"an explicit application/json body answered {labelled!r}, the unlabelled one {refused!r}"
    )

    mapped = _post(f"{base}/jsononly", ctx.http_verify, None)
    assert mapped == (200, "templated"), (
        f"a body with no Content-Type where application/json is mapped answered {mapped!r}"
    )
    again = _post(f"{base}/xmlonly", ctx.http_verify, "application/xml")
    assert again == (200, "templated"), f"the xml control after the refusal answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
