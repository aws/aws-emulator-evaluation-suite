"""import-minimum-compression-size-past-ten-mib-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-minimum-compression-size-past-ten-mib-rejected"
GROUP = "import"
SERVICES = ["apigateway"]

_MAX = 10485760
_GONE = ("NotFoundException",)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An import whose minimum-compression-size extension is one byte past 10 MiB is refused and
    creates no API, while the same document at exactly 10 MiB imports with that threshold.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-minimum-compression-size.html
    """
    ag = ctx.client("apigateway")
    ok_title = ctx.unique_name("sim2real-gzmax-")
    ok_id = _retry(ag.import_rest_api, body=_doc(ok_title, _MAX),
                   parameters={"endpointConfigurationTypes": "REGIONAL"})["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, ok_id))
    _retry(ag.tag_resource, resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{ok_id}",
           tags={"sim2real": CHECK})
    got = ag.get_rest_api(restApiId=ok_id).get("minimumCompressionSize")
    assert got == _MAX, f"the 10 MiB import reads back minimumCompressionSize {got!r}"

    bad_title = ctx.unique_name("sim2real-gzover-")
    code, message, leaked = _refusal(ctx, ag, _doc(bad_title, _MAX + 1))
    assert leaked is None, f"the over-limit import was accepted: threshold {leaked!r}, warnings {message!r}"
    want = ("BadRequestException", "Invalid minimum compression size, must be between 0 and 10485760")
    assert (code, message) == want, f"the over-limit import answered {(code, message)!r}"
    named = _apis_named(ag, bad_title)
    assert named == [], f"{len(named)} API(s) carry the refused import's title"


def _doc(title: str, size: int) -> bytes:
    return json.dumps({
        "swagger": "2.0",
        "info": {"title": title, "version": "1"},
        "x-amazon-apigateway-minimum-compression-size": size,
        "paths": {"/ping": {"get": {
            "responses": {"200": {"description": "ok"}},
            "x-amazon-apigateway-integration": {
                "type": "mock",
                "requestTemplates": {"application/json": '{"statusCode": 200}'},
                "responses": {"default": {"statusCode": "200"}},
            },
        }}},
    }).encode()


def _refusal(ctx, ag, body: bytes):
    """(code, message, None) for a refused import; an accepted one is cleaned up and returned."""
    try:
        created = _retry(ag.import_rest_api, body=body, parameters={"endpointConfigurationTypes": "REGIONAL"})
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), None
    ctx.on_cleanup(lambda a=created["id"]: _delete_api(ag, a))
    return None, created.get("warnings"), created.get("minimumCompressionSize", "unset")


def _apis_named(ag, title: str) -> list:
    found, position = [], None
    while True:
        page = ag.get_rest_apis(limit=500, **({"position": position} if position else {}))
        found += [a["id"] for a in page.get("items", []) if a["name"] == title]
        position = page.get("position")
        if not position:
            return found


def _retry(fn, **kw):
    """Call ``fn`` through the control plane's per-account request rate."""
    for attempt in range(8):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(8.0, 1.0 * (2 ** attempt)))
    raise AssertionError("unreachable")


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi admits one call per 30 s per account, so a throttle waits its turn."""
    deadline = time.monotonic() + 240
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
