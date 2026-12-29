"""http-api-update-key-selection-expression-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-update-key-selection-expression-rejected"
GROUP = "selection-expressions"
SERVICES = ["apigatewayv2"]

_AUTHORIZER_KEY = "$context.authorizer.usageIdentifierKey"
_HEADER_KEY = "$request.header.x-api-key"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn()`` raises; a success fails the check with its result."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateApi refuses an API key selection expression on an HTTP API with BadRequestException and
    keeps the one CreateApi stored, while a WEBSOCKET API takes the same update.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-api-selection-expressions.html
    """
    agw = ctx.client("apigatewayv2")

    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-keysel-http-"),
        ProtocolType="HTTP",
        ApiKeySelectionExpression=_AUTHORIZER_KEY,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=http_id: agw.delete_api(ApiId=a), "NotFoundException"))
    created = agw.get_api(ApiId=http_id).get("ApiKeySelectionExpression")
    assert created == _AUTHORIZER_KEY, f"the HTTP API was created with {created!r}"

    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-keysel-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        ApiKeySelectionExpression=_AUTHORIZER_KEY,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=ws_id: agw.delete_api(ApiId=a), "NotFoundException"))
    agw.update_api(ApiId=ws_id, ApiKeySelectionExpression=_HEADER_KEY)
    ws_expr = agw.get_api(ApiId=ws_id).get("ApiKeySelectionExpression")
    assert ws_expr == _HEADER_KEY, f"the WEBSOCKET API update read back {ws_expr!r}"

    got = _refusal(
        lambda: agw.update_api(
            ApiId=http_id, ApiKeySelectionExpression=_HEADER_KEY, Description="after"
        )
    )
    expected = ("BadRequestException", "HTTP APIs currently do not support an ApiKeySelectionExpression")
    assert got == expected, f"the HTTP API update was refused with {got!r}, not {expected!r}"

    after = agw.get_api(ApiId=http_id)
    assert after.get("ApiKeySelectionExpression") == _AUTHORIZER_KEY, (
        f"the refused update changed the expression to {after.get('ApiKeySelectionExpression')!r}"
    )
    assert "Description" not in after, (
        f"the refused update still applied its Description {after['Description']!r}"
    )

    agw.update_api(ApiId=http_id, Description="after")
    kept = agw.get_api(ApiId=http_id)
    assert (kept.get("Description"), kept.get("ApiKeySelectionExpression")) == (
        "after",
        _AUTHORIZER_KEY,
    ), (
        "the same update without the expression read back "
        f"{(kept.get('Description'), kept.get('ApiKeySelectionExpression'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
