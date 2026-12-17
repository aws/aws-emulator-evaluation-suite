"""update-resource-json-identifier-naming-two-identifiers-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-json-identifier-naming-two-identifiers-rejected"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

RESOURCE_TYPE = "AWS::AppConfig::Application"
STOPPED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
ORIGINAL = "unchanged unless one identifier is named"
PATCHED = "patched after the identifier was corrected"


def _remove_app(appconfig, app_name: str) -> None:
    """Teardown of the applications named with this run's name; not-found means it is gone."""
    pages = appconfig.get_paginator("list_applications").paginate()
    for found in [i["Id"] for page in pages for i in page["Items"] if i["Name"] == app_name]:
        try:
            appconfig.delete_application(ApplicationId=found)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _poll_request(cc, token: str, ceiling_s: float) -> dict:
    """The request's ProgressEvent once it stops; AssertionError past ceiling_s."""
    stop_at = time.monotonic() + ceiling_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in STOPPED:
            return event
        if time.monotonic() > stop_at:
            raise AssertionError(f"request {token} still running after {ceiling_s}s: {event!r}")
        time.sleep(2)


def _code_and_message(call) -> tuple[str, str]:
    """What the refused call answered; an accepted call fails the check."""
    try:
        returned = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected UpdateResource to be refused, it returned {returned!r}")


def _identifier_list(cfn) -> str:
    """The schema's identifiers as the refusal lists them: secondary ones, then the primary."""
    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=RESOURCE_TYPE)["Schema"])
    sets = [*schema.get("additionalIdentifiers", []), schema["primaryIdentifier"]]
    return "[" + ", ".join(f"[{', '.join(s)}]" for s in sets) + "]"


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource refuses a JSON identifier naming both ApplicationId and Name with
    ValidationException and applies nothing; the same patch with one identifier then applies.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    appconfig = ctx.client("appconfig")
    cfn = ctx.client("cloudformation")
    left = ctx.time_left()
    ceiling = 120.0 if left is None else max(20.0, min(120.0, left / 4))

    app_name = ctx.unique_name("sim2real-cc-bothid-")
    begun = cc.create_resource(
        TypeName=RESOURCE_TYPE,
        DesiredState=json.dumps({
            "Name": app_name,
            "Description": ORIGINAL,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda: _remove_app(appconfig, app_name))
    made = _poll_request(cc, begun["RequestToken"], ceiling)
    application_id = made.get("Identifier")
    assert made["OperationStatus"] == "SUCCESS" and application_id, f"the create ended {made!r}"
    assert re.fullmatch(r"[a-z0-9]{4,7}", application_id), (
        f"the create names ApplicationId {application_id!r}"
    )

    patch = json.dumps([{"op": "replace", "path": "/Description", "value": PATCHED}])
    code, message = _code_and_message(
        lambda: cc.update_resource(
            TypeName=RESOURCE_TYPE,
            Identifier=json.dumps({"ApplicationId": application_id, "Name": app_name}),
            PatchDocument=patch,
        )
    )
    assert (code, message) == (
        "ValidationException",
        "When specifying the identifier as JSON, you must specify exactly one identifier from "
        f"{_identifier_list(cfn)}, and no additional properties can be specified",
    ), f"a two-identifier UpdateResource was answered {code!r} / {message!r}"

    untouched = appconfig.get_application(ApplicationId=application_id)
    assert untouched["Description"] == ORIGINAL, (
        f"after the refused update AppConfig serves Description {untouched['Description']!r}, "
        f"expected the original"
    )

    accepted = cc.update_resource(
        TypeName=RESOURCE_TYPE,
        Identifier=json.dumps({"ApplicationId": application_id}),
        PatchDocument=patch,
    )["ProgressEvent"]
    finished = _poll_request(cc, accepted["RequestToken"], ceiling)
    assert (finished["Operation"], finished["OperationStatus"]) == ("UPDATE", "SUCCESS"), (
        f"the one-identifier update ended {finished!r}"
    )
    patched = appconfig.get_application(ApplicationId=application_id)
    assert patched["Description"] == PATCHED, (
        f"AppConfig serves Description {patched['Description']!r} after the accepted update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
