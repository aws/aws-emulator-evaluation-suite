"""rest-api-created-without-disable-flag-serves-default-endpoint."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-created-without-disable-flag-serves-default-endpoint"
GROUP = "rest-api-endpoint"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "rest-api-created-without-disable-flag-serves-default-endpoint"}
_PAYLOAD = {"served": "default-endpoint"}
_API_ID = re.compile(r"[a-z0-9]{10}")


def _backoff(fn, **kwargs):
    """Call fn(**kwargs), waiting out TooManyRequestsException for at most eight attempts."""
    pause = 1.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_api(ag, api_id):
    def undo() -> None:
        try:
            _backoff(ag.delete_rest_api, restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _serve_mock(ag, api_id, root_id):
    """A GET /probe answered by a MOCK integration with a fixed JSON body, deployed to `live`."""
    res = _backoff(ag.create_resource, restApiId=api_id, parentId=root_id, pathPart="probe")["id"]
    common = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _backoff(ag.put_method, authorizationType="NONE", **common)
    _backoff(ag.put_integration, type="MOCK",
             requestTemplates={"application/json": '{"statusCode": 200}'}, **common)
    _backoff(ag.put_method_response, statusCode="200", **common)
    _backoff(ag.put_integration_response, statusCode="200",
             responseTemplates={"application/json": json.dumps(_PAYLOAD)}, **common)
    _backoff(ag.create_deployment, restApiId=api_id, stageName="live")


def _get(ctx, url):
    resp = requests.get(url, verify=ctx.http_verify, timeout=15)
    return resp.status_code, resp.text


def _until_status(ctx, url, status, budget_s=150.0):
    """Poll GET url until it answers `status`; raise with the last answer when the budget ends."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 60.0, 10.0))
    while True:
        got = _get(ctx, url)
        if got[0] == status:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered {status}; last answer {got[0]} {got[1][:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A REST API created without disableExecuteApiEndpoint stores it as false and its deployed stage
    is served on the default execute-api endpoint, while one created with it true refuses there.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-disable-default-endpoint.html
    """
    ag = ctx.client("apigateway")

    plain = _backoff(ag.create_rest_api, name=ctx.unique_name("sim2real-dflt-on-"),
                     endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG)
    ctx.on_cleanup(_remove_api(ag, plain["id"]))
    shut = _backoff(ag.create_rest_api, name=ctx.unique_name("sim2real-dflt-off-"),
                    endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
                    disableExecuteApiEndpoint=True)
    ctx.on_cleanup(_remove_api(ag, shut["id"]))
    for made in (plain, shut):
        assert _API_ID.fullmatch(made["id"]), (
            f"CreateRestApi returned an id of {len(made['id'])} characters not of ten lowercase "
            "alphanumerics")

    assert plain["disableExecuteApiEndpoint"] is False, (
        f"CreateRestApi without the flag answered disableExecuteApiEndpoint="
        f"{plain.get('disableExecuteApiEndpoint')!r}, expected False")
    stored = ag.get_rest_api(restApiId=plain["id"])
    assert stored["disableExecuteApiEndpoint"] is False, (
        f"GetRestApi read disableExecuteApiEndpoint={stored.get('disableExecuteApiEndpoint')!r} "
        "for an API created without it, expected False")
    stored_shut = ag.get_rest_api(restApiId=shut["id"])
    assert stored_shut["disableExecuteApiEndpoint"] is True, (
        f"GetRestApi read disableExecuteApiEndpoint={stored_shut.get('disableExecuteApiEndpoint')!r} "
        "for an API created with it true")

    _serve_mock(ag, shut["id"], shut["rootResourceId"])
    _serve_mock(ag, plain["id"], plain["rootResourceId"])

    plain_url = ctx.api_url(plain["id"], "live") + "/probe"
    _, body = _until_status(ctx, plain_url, 200)
    assert json.loads(body) == _PAYLOAD, f"default endpoint served {body[:300]!r}, expected {_PAYLOAD!r}"

    shut_url = ctx.api_url(shut["id"], "live") + "/probe"
    for _ in range(3):
        status, body = _get(ctx, shut_url)
        assert status == 403, f"disabled default endpoint answered {status} {body[:300]!r}, expected 403"
        assert json.loads(body) == {"message": "Forbidden"}, f"disabled endpoint body was {body[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
