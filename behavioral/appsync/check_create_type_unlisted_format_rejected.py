"""create-type-unlisted-format-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-type-unlisted-format-rejected"
GROUP = "types"
SERVICES = ["appsync"]

_TYPE_NAME = "Parcel"
_DEFINITION = "type Parcel { trackingCode: ID! weightGrams: Int }"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(call, *gone: str):
    def undo() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return undo


def _sdl_type_names(appsync, api_id: str) -> set[str]:
    pages = appsync.get_paginator("list_types").paginate(apiId=api_id, format="SDL")
    return {t["name"] for page in pages for t in page["types"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateType refuses a definition format outside SDL and JSON and stores nothing, while
    the same definition sent as SDL is then created under its own name.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-typefmt-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    code, message = _refusal(
        lambda: appsync.create_type(apiId=api_id, definition=_DEFINITION, format="YAML")
    )
    assert code == "BadRequestException", f"format YAML drew {code!r}: {message!r}"
    assert message == "Unable to parse provided type definition.", (
        f"format YAML drew the message {message!r}"
    )

    assert _TYPE_NAME not in _sdl_type_names(appsync, api_id), (
        f"type {_TYPE_NAME!r} is listed after its only create was refused"
    )

    made = appsync.create_type(apiId=api_id, definition=_DEFINITION, format="SDL")["type"]
    ctx.on_cleanup(
        _drop(
            lambda: appsync.delete_type(apiId=api_id, typeName=_TYPE_NAME),
            "NotFoundException",
        )
    )
    assert made["name"] == _TYPE_NAME and made["format"] == "SDL", (
        f"the SDL create returned name {made.get('name')!r} and format {made.get('format')!r}"
    )

    read = appsync.get_type(apiId=api_id, typeName=_TYPE_NAME, format="SDL")["type"]
    assert read["name"] == _TYPE_NAME, f"GetType returned the type named {read.get('name')!r}"
    assert "trackingCode" in read["definition"], (
        f"the stored definition lost its trackingCode field: {read['definition']!r}"
    )
    # A listing may trail the create; poll until it settles on the expected set.
    for attempt in range(8):
        listed = _sdl_type_names(appsync, api_id)
        if listed == {_TYPE_NAME}:
            break
        time.sleep(2**attempt / 4)
    assert listed == {_TYPE_NAME}, f"the API lists SDL types {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
