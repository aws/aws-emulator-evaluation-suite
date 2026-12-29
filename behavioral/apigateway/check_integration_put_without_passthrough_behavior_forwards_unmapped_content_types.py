"""integration-put-without-passthrough-behavior-forwards-unmapped-content-types."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-put-without-passthrough-behavior-forwards-unmapped-content-types"
GROUP = "integration"
SERVICES = ["apigateway"]

_STAGE = "edge"
# A raw body a MOCK integration reads its status from when the body is forwarded untransformed.
_RAW = b'{"statusCode": 202}'


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(url: str, verify, content_type: str, body: bytes):
    """One POST; (status, body) for any HTTP answer, (None, reason) when nothing answered."""
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=20) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except (urllib.error.URLError, OSError) as err:
        return None, repr(err)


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


def _post_mock(ag, api_id: str, parent: str, part: str, templates: dict, **passthrough) -> str:
    """POST /<part> on MOCK: a 200 labelled "mapped" by default, a 202 labelled "forwarded"."""
    rid = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                       requestTemplates=templates, **passthrough)
    for status, pattern, label in (("200", "", "mapped"), ("202", "202", "forwarded")):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                               statusCode=status)
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                    statusCode=status, selectionPattern=pattern,
                                    responseTemplates={"application/json": label})
    return rid


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An integration put without passthroughBehavior reads back WHEN_NO_MATCH and forwards a body
    whose Content-Type no template maps untransformed, with or without templates, where an
    explicit WHEN_NO_TEMPLATES twin refuses the same request 415 and maps application/json.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway", config=Config(retries={"mode": "standard", "max_attempts": 8}))
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-passdefault-"),
                                description="sim2real default passthrough",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(deleter, api_id))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    json_only = {"application/json": '{"statusCode": 200}'}
    implicit = _post_mock(ag, api_id, root, "implicit", json_only)
    _post_mock(ag, api_id, root, "bare", {})
    _post_mock(ag, api_id, root, "strict", json_only, passthroughBehavior="WHEN_NO_TEMPLATES")

    integ = ag.get_integration(restApiId=api_id, resourceId=implicit, httpMethod="POST")
    assert integ.get("passthroughBehavior") == "WHEN_NO_MATCH", (
        f"an integration put without passthroughBehavior reads {integ.get('passthroughBehavior')!r}"
    )

    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    ctx.on_cleanup(lambda: _drop_stage(ag, api_id))
    base = ctx.api_url(api_id, _STAGE)

    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        warm = _send(f"{base}/implicit", ctx.http_verify, "application/json", b"{}")
        if warm == (200, "mapped"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served the mapped request; last {warm!r}")
        time.sleep(2)

    for content_type in ("text/plain", "application/xml"):
        got = _send(f"{base}/implicit", ctx.http_verify, content_type, _RAW)
        assert got == (202, "forwarded"), (
            f"a {content_type} body under the default passthrough answered {got!r}"
        )
    got = _send(f"{base}/bare", ctx.http_verify, "application/json", _RAW)
    assert got == (202, "forwarded"), f"a body with no templates defined answered {got!r}"

    got = _send(f"{base}/strict", ctx.http_verify, "text/plain", _RAW)
    assert got == (415, '{"message": "Unsupported Media Type"}'), (
        f"the WHEN_NO_TEMPLATES twin answered the unmapped body with {got!r}"
    )
    got = _send(f"{base}/strict", ctx.http_verify, "application/json", _RAW)
    assert got == (200, "mapped"), f"the WHEN_NO_TEMPLATES twin answered a mapped body with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
