"""secondary-identifier-json-names-the-resource-for-read-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-identifier-json-names-the-resource-for-read-update-and-delete"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

APP_TYPE = "AWS::AppConfig::Application"


def _until_done(cc, token: str) -> dict:
    """The terminal ProgressEvent of ``token``; raises after 150 s of polling."""
    cutoff = time.monotonic() + 150
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ("SUCCESS", "FAILED", "CANCEL_COMPLETE"):
            return event
        if time.monotonic() > cutoff:
            raise AssertionError(f"request remained {event['OperationStatus']!r} past 150 s")
        time.sleep(2)


def _delete_app(cc, app_id: str):
    """A cleanup removing application ``app_id``; only NotFound counts as already removed."""

    def undo() -> None:
        try:
            token = cc.delete_resource(TypeName=APP_TYPE, Identifier=app_id)["ProgressEvent"][
                "RequestToken"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _until_done(cc, token)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"application delete ended {event!r}")

    return undo


def _error(fn) -> tuple:
    """(code, message) of the ClientError from ``fn``; success raises naming the reply."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {out!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A secondary identifier given as JSON ({"Name": ...}) names the same resource as its minted
    primary identifier for GetResource, UpdateResource and DeleteResource; naming both is refused.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-secondary-")
    by_name = json.dumps({"Name": name})

    created = _until_done(cc, cc.create_resource(
        TypeName=APP_TYPE,
        DesiredState=json.dumps({
            "Name": name,
            "Description": "first",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )["ProgressEvent"]["RequestToken"])
    app_id = created.get("Identifier") or ""
    if app_id:
        ctx.on_cleanup(_delete_app(cc, app_id))
    assert created["OperationStatus"] == "SUCCESS", f"the application create ended {created!r}"
    # AppConfig mints application ids of four to seven lower-case letters and digits.
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"minted ApplicationId {app_id!r} is off shape"

    seen = cc.get_resource(TypeName=APP_TYPE, Identifier=by_name)["ResourceDescription"]
    props = json.loads(seen["Properties"])
    assert (seen["Identifier"], props.get("ApplicationId"), props.get("Name")) == (
        app_id, app_id, name
    ), f"the read by Name resolved to {seen['Identifier']!r} with properties {props!r}"

    both = _error(lambda: cc.get_resource(
        TypeName=APP_TYPE, Identifier=json.dumps({"Name": name, "ApplicationId": app_id})
    ))
    assert both == (
        "ValidationException",
        "When specifying the identifier as JSON, you must specify exactly one identifier from "
        "[[/properties/Name], [/properties/ApplicationId]], and no additional properties can be "
        "specified",
    ), f"a JSON identifier naming both Name and ApplicationId answered {both!r}"

    updated = _until_done(cc, cc.update_resource(
        TypeName=APP_TYPE,
        Identifier=by_name,
        PatchDocument=json.dumps([{"op": "replace", "path": "/Description", "value": "second"}]),
    )["ProgressEvent"]["RequestToken"])
    assert (updated["OperationStatus"], updated.get("Identifier")) == ("SUCCESS", app_id), (
        f"the update by Name ended {updated['OperationStatus']!r} for {updated.get('Identifier')!r}"
    )
    by_id = json.loads(
        cc.get_resource(TypeName=APP_TYPE, Identifier=app_id)["ResourceDescription"]["Properties"]
    )
    assert by_id.get("Description") == "second", (
        f"the read by ApplicationId shows Description {by_id.get('Description')!r} after the update"
    )

    deleted = _until_done(cc, cc.delete_resource(
        TypeName=APP_TYPE, Identifier=by_name
    )["ProgressEvent"]["RequestToken"])
    assert (deleted["OperationStatus"], deleted.get("Identifier")) == ("SUCCESS", app_id), (
        f"the delete by Name ended {deleted['OperationStatus']!r} for {deleted.get('Identifier')!r}"
    )
    code, message = _error(lambda: cc.get_resource(TypeName=APP_TYPE, Identifier=app_id))
    start = (
        f"{APP_TYPE} Handler returned status FAILED: Application with Id {app_id} could not be "
        f"found for account {ctx.account}. (Service: AppConfig, Status Code: 404, Request ID: "
    )
    # The request id and token in the middle are minted per call.
    assert code == "ResourceNotFoundException" and message.startswith(start) and message.endswith(
        ")"
    ), f"after the delete by Name the read by ApplicationId answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
