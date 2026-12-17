"""list-iterable-forms-overlong-identifier-not-found-empty-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-iterable-forms-overlong-identifier-not-found-empty-rejected"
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
    """ListIterableForms answers an existing asset's 1087-character identifier with an empty column
    list, a 1088-character or space-bearing one with EntityNotFoundException naming it, and refuses
    an empty one as input.
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-iterable-id-") + "-"
    asset_id = stem + "q" * (1087 - len(stem))
    forms = {
        _LINK_TYPE: {
            "FormTypeIdentifier": _LINK_TYPE,
            "Content": json.dumps({"uri": "s3://amzn-s3-demo-bucket/guides/columns.md"}),
        }
    }
    glue.put_asset(AssetTypeIdentifier=_LINK_TYPE, Identifier=asset_id, Name="iterable-bounds", Forms=forms)
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_asset(Identifier=asset_id)))

    fetched = None
    deadline = time.monotonic() + min(60.0, ctx.time_left())
    while True:
        try:
            fetched = glue.get_asset(Identifier=asset_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert fetched is not None, "GetAsset never returned the created asset"
    assert len(fetched["Id"]) == 1087, f"GetAsset returned an Id of {len(fetched['Id'])} characters"

    listed = glue.list_iterable_forms(AssetIdentifier=asset_id, IterableFormName="columns")
    assert listed["Items"] == [], f"a reference link lists columns {listed['Items']!r}, expected none"

    lead = "Asset not found: "
    for probe in (asset_id + "q", stem + "with space"):
        code, message = _refusal(
            lambda p=probe: glue.list_iterable_forms(AssetIdentifier=p, IterableFormName="columns")
        )
        assert (code, message[: len(lead)]) == ("EntityNotFoundException", lead), (
            f"an identifier of {len(probe)} characters gave {code!r} with a message opening "
            f"{message[: len(lead)]!r}, expected EntityNotFoundException {lead!r}"
        )
        named = message[len(lead):]
        assert named == probe, (
            f"the not-found message names an identifier of {len(named)} characters, "
            f"expected the {len(probe)} sent"
        )

    got = _refusal(lambda: unchecked.list_iterable_forms(AssetIdentifier="", IterableFormName="columns"))
    assert got == ("InvalidInputException", "assetIdentifier is required"), (
        f"an empty AssetIdentifier gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
