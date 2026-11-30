"""mock-response-override-header-and-status-win-over-default-mapping-per-request."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-response-override-header-and-status-win-over-default-mapping-per-request"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_HEADER = "Route-Tier"
_MAPPED = "standard-lane"
_OVERRIDE = "priority-lane"
# Only a request whose ?tier= is "gold" sets the overrides; every other request keeps the
# integration response's mapped header and its 200.
_RESPONSE = (
    "#set($tier = $input.params('tier'))\n"
    "#if($tier == \"gold\")\n"
    f"#set($context.responseOverride.header.{_HEADER} = \"{_OVERRIDE}\")\n"
    "#set($context.responseOverride.status = 207)\n"
    "#end\n"
    "{\"tier\": \"$util.escapeJavaScript($tier)\"}"
)


def _gone_ok(delete, *missing: str):
    """Cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _paced(call, *, attempts: int = 8):
    """Run ``call`` again only while the control plane answers TooManyRequestsException."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(6.0, 0.5 * 2**n))
    raise AssertionError("unreachable")


def _get(url: str, tier: str, verify):
    """One GET to the stage: (status, the Route-Tier header, text)."""
    answer = requests.get(url, params={"tier": tier}, timeout=20, verify=verify)
    return answer.status_code, answer.headers.get(_HEADER), answer.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.responseOverride set by a MOCK response template on one request replaces the header
    value the integration response maps by default and the declared 200, while a request that sets
    no override on the same method keeps both.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    ag = ctx.client("apigateway")
    api = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-override-"),
        description="sim2real responseOverride template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="lane"))["id"]
    _paced(lambda: ag.put_method(
        restApiId=api, resourceId=leaf, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.tier": False},
    ))
    _paced(lambda: ag.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    ))
    for code in ("200", "207"):
        _paced(lambda c=code: ag.put_method_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c,
            responseParameters={f"method.response.header.{_HEADER}": False}))
    _paced(lambda: ag.put_integration_response(
        restApiId=api, resourceId=leaf, httpMethod="GET", statusCode="200", selectionPattern="",
        responseParameters={f"method.response.header.{_HEADER}": f"'{_MAPPED}'"},
        responseTemplates={"application/json": _RESPONSE},
    ))

    stage = "lane"
    _paced(lambda: ag.create_deployment(restApiId=api, stageName=stage))
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_stage(restApiId=api, stageName=stage)),
                            "NotFoundException"))
    url = f"{ctx.rest_api_url(api, stage)}/lane"
    verify = ctx.http_verify

    deadline = time.monotonic() + 150.0
    while True:
        status, header, text = _get(url, "silver", verify)
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert (status, header, text) == (200, _MAPPED, '{"tier": "silver"}'), (
        f"with no override the mapped header {_MAPPED!r} and the declared 200 apply; got "
        f"{status!r} {header!r} {text[:300]!r}"
    )

    status, header, text = _get(url, "gold", verify)
    assert status == 207, f"the status override must turn 200 into 207; got {status!r} {text[:300]!r}"
    assert header == _OVERRIDE, (
        f"the header override must replace the mapped {_MAPPED!r} with {_OVERRIDE!r}; got {header!r}"
    )
    assert text == '{"tier": "gold"}', f"the template body must still render; got {text[:300]!r}"

    status, header, text = _get(url, "bronze", verify)
    assert (status, header) == (200, _MAPPED), (
        f"an override on one request must not carry to the next; got {status!r} {header!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
