"""list-resources-names-rest-api-by-service-minted-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-names-rest-api-by-service-minted-id"
GROUP = "discovery"
SERVICES = ["cloudcontrol"]

REST_API = "AWS::ApiGateway::RestApi"
_FINISHED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _finish(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
    """The ProgressEvent of ``token`` once it is terminal; raises if it is not by the deadline."""
    left = ctx.time_left()
    cap = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))
    stop = time.monotonic() + cap
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _FINISHED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request was {event['OperationStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _delete_api(ctx, cc, create_token: str):
    """Cleanup deleting the REST API the create request made, found through that request's id.

    DeleteRestApi is rate limited per account, so a throttled delete is retried a bounded number of times.
    """

    def undo() -> None:
        made = _finish(ctx, cc, create_token, ceiling_s=50.0)
        api_id = made.get("Identifier")
        if made["OperationStatus"] != "SUCCESS" or not api_id:
            return
        for attempt in range(6):
            try:
                token = cc.delete_resource(TypeName=REST_API, Identifier=api_id)[
                    "ProgressEvent"]["RequestToken"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            event = _finish(ctx, cc, token, ceiling_s=50.0)
            if event["OperationStatus"] == "SUCCESS" or event.get("ErrorCode") == "NotFound":
                return
            if event.get("ErrorCode") == "Throttling" and attempt < 5:
                time.sleep(min(30.0, 8.0 * 2 ** attempt))
                continue
            raise AssertionError(f"REST API delete ended as {event!r}")

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of a call that must be refused; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _listing_until(ctx, cc, api_id: str) -> dict[str, dict]:
    """Listed REST APIs keyed by Identifier, read until ``api_id`` appears."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    stop = time.monotonic() + cap
    while True:
        pages = cc.get_paginator("list_resources").paginate(TypeName=REST_API)
        listed = {d["Identifier"]: d for page in pages for d in page["ResourceDescriptions"]}
        if api_id in listed:
            return listed
        if time.monotonic() > stop:
            raise AssertionError(f"the new REST API never appeared in ListResources in {cap:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResources names a REST API by the RestApiId the service minted, not the Name sent;
    that id reads it back through GetResource, while the Name is no identifier and is not found.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccapi-")

    started = cc.create_resource(TypeName=REST_API, DesiredState=json.dumps({
        "Name": name,
        "Description": "identifier minted by the service",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    create_token = started["ProgressEvent"]["RequestToken"]
    ctx.on_cleanup(_delete_api(ctx, cc, create_token))
    event = _finish(ctx, cc, create_token)
    assert event["OperationStatus"] == "SUCCESS", f"REST API create did not succeed: {event!r}"
    api_id = event["Identifier"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"the create named an identifier of shape {len(api_id)} chars, expected a 10-char id"
    )
    assert api_id != name, "the identifier echoed the Name instead of a minted id"

    listed = _listing_until(ctx, cc, api_id)
    assert name not in listed, "ListResources also named the REST API by its Name"
    mine = json.loads(listed[api_id]["Properties"])
    assert mine.get("RestApiId") == api_id, (
        f"the listed Properties carry RestApiId {mine.get('RestApiId')!r}, not the listed Identifier"
    )

    described = cc.get_resource(TypeName=REST_API, Identifier=api_id)["ResourceDescription"]
    assert described["Identifier"] == api_id, "GetResource answered for another identifier"
    state = json.loads(described["Properties"])
    assert (state.get("RestApiId"), state.get("Name")) == (api_id, name), (
        f"GetResource by the listed id read RestApiId/Name {state.get('RestApiId')!r}/{state.get('Name')!r}"
    )

    code, message = _refusal(lambda: cc.get_resource(TypeName=REST_API, Identifier=name))
    # After "Request ID: " the message holds only per-request ids, which no response returns.
    stem, _, tail = message.partition(" Request ID: ")
    assert (code, stem) == (
        "ResourceNotFoundException",
        "AWS::ApiGateway::RestApi Handler returned status FAILED: Invalid API identifier specified "
        f"{ctx.account}:{name} (Service: ApiGateway, Status Code: 404,",
    ), f"GetResource by the Name gave {code!r} with a message of {len(message)} chars"
    assert re.fullmatch(
        r"[0-9a-f-]{36}\) \(SDK Attempt Count: \d+\) \(HandlerErrorCode: NotFound, RequestToken: [0-9a-f-]{36}\)",
        tail,
    ), f"the not-found message ended unexpectedly: {tail[-80:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
