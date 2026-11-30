"""update-websocket-api-rejects-an-unexpected-selection-variable-and-keeps-the-old-expression."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-websocket-api-rejects-an-unexpected-selection-variable-and-keeps-the-old-expression"
GROUP = "negative-boundary"
SERVICES = ["apigatewayv2"]

_PREFIX = "sim2real-flint-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-flint"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApi re-pointing a live WEBSOCKET API's route selection at a bare $request.body is refused
    and leaves the body.action expression in force; a valid body field is then accepted and read back,
    so a bad edit can never strand the routing the API's messages depend on."""
    gw = ctx.client("apigatewayv2")
    api_id = gw.create_api(Name=ctx.unique_name(f"{_PREFIX}wsapi-"), ProtocolType="WEBSOCKET",
                           RouteSelectionExpression="$request.body.action", Tags=_TAGS)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))

    # Positive control: an update of another member on the same API is accepted.
    gw.update_api(ApiId=api_id, Description="agent message gateway")
    got = gw.get_api(ApiId=api_id)
    assert (got["Description"], got["RouteSelectionExpression"]) == (
        "agent message gateway", "$request.body.action"), (
        f"the control update read back {got.get('Description')!r} / "
        f"{got.get('RouteSelectionExpression')!r}")

    # Break exactly one thing: a selection expression naming the whole body, not a field of it.
    err = _error(lambda: gw.update_api(ApiId=api_id, RouteSelectionExpression="$request.body"))
    assert err == ("BadRequestException", "Unexpected variable in selection expression: $request.body"), (
        f"UpdateApi with a bare $request.body selection was answered {err!r}")
    kept = gw.get_api(ApiId=api_id)["RouteSelectionExpression"]
    assert kept == "$request.body.action", (
        f"the refused update changed the route selection expression to {kept!r}")

    # Restore: the same update naming a body field is accepted and is what GetApi now serves.
    updated = gw.update_api(ApiId=api_id, RouteSelectionExpression="$request.body.type")
    assert updated["RouteSelectionExpression"] == "$request.body.type", (
        f"the valid update answered {updated.get('RouteSelectionExpression')!r}")
    now = gw.get_api(ApiId=api_id)["RouteSelectionExpression"]
    assert now == "$request.body.type", f"GetApi after the valid update reads {now!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
