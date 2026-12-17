"""put-asset-asset-type-identifier-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-asset-asset-type-identifier-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAsset refuses an AssetTypeIdentifier of 257 characters or of none by its length rule and
    stores nothing; a 256-character one is refused by the form rule instead, and a built-in type
    creates the asset.
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))
    asset_id = ctx.unique_name("sim2real-assettype-len-")
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_asset(Identifier=asset_id)))
    forms = {
        _LINK_TYPE: {
            "FormTypeIdentifier": _LINK_TYPE,
            "Content": json.dumps({"uri": "s3://amzn-s3-demo-bucket/guides/catalog.md"}),
        }
    }

    def put(client, type_id):
        return client.put_asset(
            AssetTypeIdentifier=type_id, Identifier=asset_id, Name=asset_id, Forms=forms
        )

    prefix = "1 validation error detected: Value at 'assetTypeIdentifier' failed to satisfy constraint: "
    got = _refusal(lambda: put(glue, "T" * 257))
    assert got == ("InvalidInputException", prefix + "Member must have length less than or equal to 256"), (
        f"a 257-character AssetTypeIdentifier gave {got!r}"
    )
    got = _refusal(lambda: put(unchecked, ""))
    assert got == ("InvalidInputException", prefix + "Member must have length greater than or equal to 1"), (
        f"an empty AssetTypeIdentifier gave {got!r}"
    )
    got = _refusal(lambda: put(glue, "T" * 256))
    assert got == (
        "InvalidInputException",
        f"forms in the reserved 'amazon' namespace are not allowed in PutAsset: {_LINK_TYPE}",
    ), f"a 256-character unknown AssetTypeIdentifier gave {got!r}, expected the form-namespace refusal"

    lead = "Asset not found: "
    code, message = _refusal(lambda: glue.get_asset(Identifier=asset_id))
    assert (code, message[: len(lead)]) == ("EntityNotFoundException", lead), (
        f"after the refused puts GetAsset gave {code!r} with a message opening "
        f"{message[: len(lead)]!r}, expected EntityNotFoundException {lead!r}"
    )
    named = message[len(lead):]
    assert named == asset_id, (
        f"the not-found message names an identifier of {len(named)} characters, "
        f"expected the {len(asset_id)} sent"
    )

    created = put(glue, _LINK_TYPE)
    assert created["AssetTypeId"] == _LINK_TYPE, f"PutAsset answered AssetTypeId {created['AssetTypeId']!r}"
    seen = None
    deadline = time.monotonic() + min(60.0, ctx.time_left())
    while True:
        try:
            fetched = glue.get_asset(Identifier=asset_id)
            seen = (fetched["Id"], fetched["AssetTypeId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise
        if seen == (asset_id, _LINK_TYPE) or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert seen == (asset_id, _LINK_TYPE), f"GetAsset settled on Id/AssetTypeId {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
