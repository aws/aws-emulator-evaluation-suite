"""create-channel-namespace-code-handlers-over-32768-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-namespace-code-handlers-over-32768-chars-rejected"
GROUP = "code-handlers-validation"
SERVICES = ["appsync"]

_HANDLER = "export function onPublish(ctx) {\n  return ctx.events;\n}\n"
_LIMIT = 32768


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _padded(total: int) -> str:
    """The onPublish handler followed by a line comment that brings it to ``total`` characters."""
    filler = total - len(_HANDLER) - len("// \n")
    return _HANDLER + "// " + "x" * filler + "\n"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannelNamespace refuses codeHandlers one character past 32768 and creates nothing; the
    same namespace with codeHandlers of exactly 32768 characters is created and stores them intact.
    """
    appsync = ctx.client("appsync")
    api_key_mode = [{"authType": "API_KEY"}]
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-codelen-"),
        eventConfig={
            "authProviders": api_key_mode,
            "connectionAuthModes": api_key_mode,
            "defaultPublishAuthModes": api_key_mode,
            "defaultSubscribeAuthModes": api_key_mode,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    namespace = ctx.unique_name("sim2real-ns-")
    over, at = _padded(_LIMIT + 1), _padded(_LIMIT)
    assert (len(over), len(at)) == (_LIMIT + 1, _LIMIT), (
        f"handler lengths are {len(over)} and {len(at)}"
    )

    try:
        created = appsync.create_channel_namespace(
            apiId=api_id, name=namespace, codeHandlers=over, tags={"sim2real": CHECK}
        )["channelNamespace"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(
            _teardown(
                lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
                "NotFoundException",
            )
        )
        raise AssertionError(
            f"CreateChannelNamespace accepted {len(over)}-character codeHandlers: {created['name']!r}"
        )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'codeHandlers' failed to satisfy constraint:"
        f" Member must have length less than or equal to {_LIMIT}",
    ), (
        f"CreateChannelNamespace with {len(over)}-character codeHandlers answered {got!r}"
    )

    absent = _refusal(lambda: appsync.get_channel_namespace(apiId=api_id, name=namespace))
    assert absent == ("NotFoundException", "Channel namespace not found."), (
        f"GetChannelNamespace after the refused create answered {absent!r}"
    )

    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, codeHandlers=at, tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
            "NotFoundException",
        )
    )
    stored = appsync.get_channel_namespace(apiId=api_id, name=namespace)["channelNamespace"]
    assert stored.get("codeHandlers") == at, (
        f"GetChannelNamespace returned codeHandlers of {len(stored.get('codeHandlers') or '')} "
        f"characters, expected the {len(at)} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
