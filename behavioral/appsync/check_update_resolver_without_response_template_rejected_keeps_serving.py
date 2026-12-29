"""update-resolver-without-response-template-rejected-keeps-serving."""
from __future__ import annotations

import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resolver-without-response-template-rejected-keeps-serving"
GROUP = "resolvers"
SERVICES = ["appsync"]

_SDL = b"type Query { forecast: String }"
_SUNNY = '{"version": "2017-02-28", "payload": {"sky": "sunny"}}'
_RAINY = '{"version": "2017-02-28", "payload": {"sky": "rainy"}}'
_SKY = "$util.toJson($context.result.sky)"
_SKY_LOUD = "$util.toJson($context.result.sky.toUpperCase())"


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


def _wait_seconds(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _schema_ready(appsync, api_id: str, ctx) -> None:
    deadline = time.monotonic() + _wait_seconds(ctx, 120)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < deadline, f"the schema never finished building: {state!r}"
        time.sleep(2)


def _forecast_until(ctx, url: str, key: str, want: str) -> dict:
    """Ask for ``forecast`` until it equals ``want``; returns the last GraphQL body."""
    target = ctx.endpoint_url(url)
    deadline = time.monotonic() + _wait_seconds(ctx, 120)
    body: dict = {}
    while True:
        reply = requests.post(
            target,
            json={"query": "{ forecast }"},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        body = reply.json() if reply.status_code == 200 else {"status": reply.status_code}
        if body.get("data") == {"forecast": want}:
            return body
        assert time.monotonic() < deadline, f"forecast never read {want!r}; last answer {body!r}"
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateResolver on a NONE-source VTL resolver that omits the response mapping template is
    refused with BadRequestException and changes nothing: the stored templates and the served
    value stay; the same update carrying a response template takes effect.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_UpdateResolver.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-updnoresp-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    assert re.fullmatch(r"[0-9a-z]{26}", api_id), f"the API id reads {api_id!r}"
    appsync.start_schema_creation(apiId=api_id, definition=_SDL)
    _schema_ready(appsync, api_id, ctx)
    appsync.create_data_source(apiId=api_id, name="static", type="NONE")
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = api["uris"]["GRAPHQL"]
    assert re.fullmatch(r"da2-[0-9a-z]{26}", key), f"the API key id reads {key!r}"
    region = re.escape(ctx.region)
    url_form = r"https://[0-9a-z]{26}\.appsync-api\." + region + r"\.[^/]+/graphql"
    assert re.fullmatch(url_form, url), f"the GraphQL URI reads {url!r}"

    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="forecast",
        dataSourceName="static",
        requestMappingTemplate=_SUNNY,
        responseMappingTemplate=_SKY,
    )
    _forecast_until(ctx, url, key, "sunny")

    code, message = _refused(
        lambda: appsync.update_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName="forecast",
            dataSourceName="static",
            requestMappingTemplate=_RAINY,
        )
    )
    assert (code, message) == ("BadRequestException", "Response mapping template not specified."), (
        f"an update with no response template was answered {code!r}: {message!r}"
    )
    kept = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="forecast")["resolver"]
    pair = (kept.get("requestMappingTemplate"), kept.get("responseMappingTemplate"))
    assert pair == (_SUNNY, _SKY), f"after the refused update the resolver holds {pair!r}"
    still = _forecast_until(ctx, url, key, "sunny")
    assert "errors" not in still, f"the field carried errors after the refusal: {still!r}"

    appsync.update_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="forecast",
        dataSourceName="static",
        requestMappingTemplate=_RAINY,
        responseMappingTemplate=_SKY_LOUD,
    )
    now = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="forecast")["resolver"]
    pair = (now.get("requestMappingTemplate"), now.get("responseMappingTemplate"))
    assert pair == (_RAINY, _SKY_LOUD), f"after the accepted update the resolver holds {pair!r}"
    changed = _forecast_until(ctx, url, key, "RAINY")
    assert "errors" not in changed, f"the updated field carried errors: {changed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
