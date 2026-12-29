"""http-api-disable-schema-validation-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-disable-schema-validation-rejected"
GROUP = "schema-validation"
SERVICES = ["apigatewayv2"]

_REFUSAL = ("BadRequestException", "HTTP APIs currently do not support schema validation")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; a call that is accepted fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _api_names(agw) -> set:
    """Every API name GetApis lists, followed across its NextToken pages."""
    names, token = set(), None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        names.update(item["Name"] for item in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DisableSchemaValidation=true is refused for an HTTP API on create and on update, and no API is
    made, while false is accepted for HTTP and true is accepted for a WebSocket API.
    """
    agw = ctx.client("apigatewayv2")
    labels = {"sim2real": CHECK}
    refused_name = ctx.unique_name("sim2real-dsv-http-")

    # Registered before the refused create, so an accepted create still leaves nothing behind.
    holder: dict = {}
    ctx.on_cleanup(_teardown(lambda: holder.get("id") and agw.delete_api(ApiId=holder["id"]),
                             "NotFoundException"))

    def create_refused():
        answer = agw.create_api(Name=refused_name, ProtocolType="HTTP",
                                DisableSchemaValidation=True, Tags=labels)
        holder["id"] = answer["ApiId"]
        return answer

    got = _refused(create_refused)
    assert got == _REFUSAL, f"CreateApi HTTP with DisableSchemaValidation=true answered {got!r}"
    assert refused_name not in _api_names(agw), "the refused CreateApi left an API with its name"

    # The legal neighbour: the same flag set to false is accepted for an HTTP API.
    http_name = ctx.unique_name("sim2real-dsv-http-ok-")
    http = agw.create_api(Name=http_name, ProtocolType="HTTP", DisableSchemaValidation=False,
                          Description="before", Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=http["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    http_id = http["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", http_id), f"CreateApi returned ApiId {http_id!r}"
    assert http["ProtocolType"] == "HTTP", f"the accepted API has protocol {http['ProtocolType']!r}"
    stored = agw.get_api(ApiId=http_id).get("DisableSchemaValidation")
    assert stored in (None, False), f"the HTTP API created with false reads {stored!r}"

    got = _refused(lambda: agw.update_api(ApiId=http_id, DisableSchemaValidation=True,
                                          Description="after"))
    assert got == _REFUSAL, f"UpdateApi HTTP with DisableSchemaValidation=true answered {got!r}"
    after = agw.get_api(ApiId=http_id)
    assert after.get("Description") == "before", (
        f"the refused update still changed Description to {after.get('Description')!r}"
    )
    assert after.get("DisableSchemaValidation") in (None, False), (
        f"the refused update left DisableSchemaValidation {after.get('DisableSchemaValidation')!r}"
    )

    # The same update without the flag applies, so the refusal was the flag's alone.
    agw.update_api(ApiId=http_id, Description="after")
    desc = agw.get_api(ApiId=http_id).get("Description")
    assert desc == "after", f"the update without the flag left Description {desc!r}"

    ws_name = ctx.unique_name("sim2real-dsv-ws-")
    ws = agw.create_api(Name=ws_name, ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action",
                        DisableSchemaValidation=True, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=ws["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    ws_id = ws["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", ws_id), f"CreateApi returned ApiId {ws_id!r}"
    ws_read = agw.get_api(ApiId=ws_id)
    # The WebSocket API takes the flag, but neither CreateApi nor GetApi returns the member.
    got = (ws_read["Name"], ws_read["ProtocolType"], ws.get("DisableSchemaValidation"),
           ws_read.get("DisableSchemaValidation"))
    assert got == (ws_name, "WEBSOCKET", None, None), f"the WebSocket API reads back as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
