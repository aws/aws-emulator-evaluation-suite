"""websocket-api-key-selection-expression-off-list-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-api-key-selection-expression-off-list-rejected"
GROUP = "api-settings"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": CHECK}
_HEADER_KEY = "$request.header.x-api-key"
_AUTHORIZER_KEY = "$context.authorizer.usageIdentifierKey"
_OFF_LIST = "$request.header.x-client-key"
_EXPECTED = (
    "BadRequestException",
    f"Invalid api key selection expression. Valid values are {_HEADER_KEY} and {_AUTHORIZER_KEY}",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the API's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _ids_named(agw, name: str) -> list:
    """Ids of every API in the Region called ``name``, read across all pages."""
    found, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        found += [a["ApiId"] for a in page.get("Items", []) if a.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return found


def _websocket(agw, name: str, **extra) -> dict:
    return agw.create_api(
        Name=name, ProtocolType="WEBSOCKET", RouteSelectionExpression="$request.body.action",
        Tags=_MARK, **extra,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A WebSocket API takes only the x-api-key header or the authorizer's usage identifier as its
    API key source: another header is refused on create and update, and an omitted one defaults.
    """
    agw = ctx.client("apigatewayv2")

    refused_name = ctx.unique_name("sim2real-wsakoff-")
    # Should the create be accepted, its API is still removed.
    ctx.on_cleanup(lambda: [agw.delete_api(ApiId=i) for i in _ids_named(agw, refused_name)])
    got = _refused(lambda: _websocket(agw, refused_name, ApiKeySelectionExpression=_OFF_LIST))
    assert got == _EXPECTED, f"CreateApi with key source {_OFF_LIST!r} was answered {got!r}"
    assert _ids_named(agw, refused_name) == [], "the refused create left an API behind"

    by_authorizer = _websocket(
        agw, ctx.unique_name("sim2real-wsakauth-"), ApiKeySelectionExpression=_AUTHORIZER_KEY
    )
    auth_id = by_authorizer["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=auth_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", auth_id), (
        f"the API id {auth_id!r} is not ten lower-case letters or digits"
    )
    stored = agw.get_api(ApiId=auth_id).get("ApiKeySelectionExpression")
    assert stored == _AUTHORIZER_KEY, f"the authorizer key source was stored as {stored!r}"

    defaulted = _websocket(agw, ctx.unique_name("sim2real-wsakdef-"))
    def_id = defaulted["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=def_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", def_id), (
        f"the API id {def_id!r} is not ten lower-case letters or digits"
    )
    stored = agw.get_api(ApiId=def_id).get("ApiKeySelectionExpression")
    assert stored == _HEADER_KEY, f"an omitted key source defaulted to {stored!r}"

    got = _refused(lambda: agw.update_api(
        ApiId=auth_id, ApiKeySelectionExpression=_OFF_LIST, Description="other-header"
    ))
    assert got == _EXPECTED, f"UpdateApi to key source {_OFF_LIST!r} was answered {got!r}"
    after = agw.get_api(ApiId=auth_id)
    assert after.get("ApiKeySelectionExpression") == _AUTHORIZER_KEY, (
        f"the refused update moved the key source to {after.get('ApiKeySelectionExpression')!r}"
    )
    assert "Description" not in after, (
        f"the refused update still applied its Description {after.get('Description')!r}"
    )

    agw.update_api(ApiId=auth_id, ApiKeySelectionExpression=_HEADER_KEY)
    moved = agw.get_api(ApiId=auth_id).get("ApiKeySelectionExpression")
    assert moved == _HEADER_KEY, f"updating to the header key source left {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
