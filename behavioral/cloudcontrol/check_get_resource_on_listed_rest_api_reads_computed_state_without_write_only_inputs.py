"""get-resource-on-listed-rest-api-reads-computed-state-without-write-only-inputs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-on-listed-rest-api-reads-computed-state-without-write-only-inputs"
GROUP = "read"
SERVICES = ["cloudcontrol"]

API_TYPE = "AWS::ApiGateway::RestApi"
_DONE_STATES = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_WRITE_ONLY = ("FailOnWarnings", "Parameters")


def _cap(ctx, ceiling_s: float) -> float:
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))


def _resolved(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
    """The request's ProgressEvent once it has ended; raises when it has not by the deadline."""
    limit = _cap(ctx, ceiling_s)
    stop = time.monotonic() + limit
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _DONE_STATES:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {limit:.0f}s")
        time.sleep(2)


def _teardown_from_request(ctx, cc, create_token: str):
    """Cleanup that deletes whatever REST API the create request produced; a failed delete raises.

    DeleteRestApi is rate limited per account, so a throttled delete is retried a bounded number of times.
    """

    def undo() -> None:
        made = _resolved(ctx, cc, create_token, ceiling_s=50.0)
        if made["OperationStatus"] != "SUCCESS" or not made.get("Identifier"):
            return
        for attempt in range(6):
            try:
                token = cc.delete_resource(TypeName=API_TYPE, Identifier=made["Identifier"])[
                    "ProgressEvent"]["RequestToken"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            event = _resolved(ctx, cc, token, ceiling_s=50.0)
            if event["OperationStatus"] == "SUCCESS" or event.get("ErrorCode") == "NotFound":
                return
            if event.get("ErrorCode") == "Throttling" and attempt < 5:
                time.sleep(min(30.0, 8.0 * 2 ** attempt))
                continue
            raise AssertionError(f"REST API delete ended as {event!r}")

    return undo


def _identifier_from_listing(ctx, cc, name: str) -> tuple[str, dict]:
    """(Identifier, listed Properties) of the REST API whose listed Name is ``name``."""
    limit = _cap(ctx, 90.0)
    stop = time.monotonic() + limit
    while True:
        for page in cc.get_paginator("list_resources").paginate(TypeName=API_TYPE):
            for desc in page["ResourceDescriptions"]:
                props = json.loads(desc["Properties"])
                if props.get("Name") == name:
                    return desc["Identifier"], props
        if time.monotonic() > stop:
            raise AssertionError(f"no listed REST API carried the Name sent within {limit:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResource on the identifier ListResources returns reads a REST API's full state: what was
    sent, plus the service-computed RootResourceId, and never the write-only inputs it accepted.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-read.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccread-")
    sent = {
        "Name": name,
        "Description": "state read back through the listed identifier",
        "MinimumCompressionSize": 2048,
        "ApiKeySourceType": "HEADER",
        "FailOnWarnings": True,
        "Parameters": {"ignore": "documentation"},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    started = cc.create_resource(TypeName=API_TYPE, DesiredState=json.dumps(sent))
    token = started["ProgressEvent"]["RequestToken"]
    ctx.on_cleanup(_teardown_from_request(ctx, cc, token))
    made = _resolved(ctx, cc, token)
    assert made["OperationStatus"] == "SUCCESS", f"REST API create did not succeed: {made!r}"
    minted = made.get("Identifier", "")
    assert re.fullmatch(r"[a-z0-9]{10}", minted), f"the create's Identifier has shape {minted!r}"
    assert minted != name, "the create's Identifier echoes the Name instead of a minted API id"

    api_id, listed = _identifier_from_listing(ctx, cc, name)
    assert api_id == made["Identifier"], "the listed identifier is not the one the create returned"

    described = cc.get_resource(TypeName=API_TYPE, Identifier=api_id)["ResourceDescription"]
    assert described["Identifier"] == api_id, "GetResource answered for another identifier"
    state = json.loads(described["Properties"])

    for key in ("Name", "Description", "MinimumCompressionSize", "ApiKeySourceType"):
        assert state.get(key) == sent[key], f"{key} read back {state.get(key)!r}, sent {sent[key]!r}"
    assert state.get("RestApiId") == api_id, "GetResource's RestApiId is not the listed identifier"
    root = state.get("RootResourceId", "")
    assert re.fullmatch(r"[a-z0-9]{10}", root), f"RootResourceId has shape {len(root)} chars"
    assert root != api_id, "RootResourceId repeats the API id instead of naming its root resource"
    returned_write_only = [k for k in _WRITE_ONLY if k in state]
    assert returned_write_only == [], f"GetResource returned write-only inputs {returned_write_only!r}"
    assert {"Key": "sim2real", "Value": CHECK} in state.get("Tags", []), (
        f"the tag sent at create is missing from the read state: {state.get('Tags')!r}"
    )
    shared = sorted(set(listed) & set(state))
    assert {"Name", "RestApiId"} <= set(shared), f"the listing and the read share only {shared!r}"
    listed_extra = sorted(k for k in shared if listed[k] != state[k])
    assert listed_extra == [], (
        f"listed properties disagree with GetResource: "
        f"{ {k: (listed[k], state.get(k)) for k in listed_extra}!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
