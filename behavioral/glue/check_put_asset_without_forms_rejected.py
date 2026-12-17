"""put-asset-without-forms-rejected."""
from __future__ import annotations

import json
import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-asset-without-forms-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
_ASSET_ID = re.compile(r"^[a-zA-Z0-9\-:/._*]{1,1087}$")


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAsset sent with no Forms map is refused by the service and creates no asset, while the
    identical request carrying the reference-link form creates it with that form's content.
    """
    glue = ctx.client("glue")
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    asset_id = ctx.unique_name("sim2real-noforms-")
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    got = _refusal(
        lambda: raw.put_asset(AssetTypeIdentifier=_LINK, Identifier=asset_id, Name=asset_id)
    )
    expected = (
        "InvalidInputException",
        "1 validation error detected: Value at 'forms' failed to satisfy constraint: Member must not be null",
    )
    assert got == expected, f"PutAsset with no Forms answered {got!r}, expected {expected!r}"

    code, message = _refusal(lambda: glue.get_asset(Identifier=asset_id))
    assert code == "EntityNotFoundException", f"GetAsset after the refused PutAsset answered code {code!r}"
    assert message.startswith("Asset not found"), f"GetAsset not-found message was {message!r}"

    link = {"uri": "https://example.com/catalog/orders.md"}
    created = raw.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=asset_id,
        Name=asset_id,
        Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps(link)}},
    )
    assert _ASSET_ID.fullmatch(created["Id"]), f"PutAsset returned an Id of length {len(created['Id'])} outside the asset id shape"
    assert created["Id"] == asset_id, "PutAsset with Forms returned an Id other than the identifier sent"

    stored = glue.get_asset(Identifier=asset_id)
    assert stored["AssetTypeId"] == _LINK, f"stored asset type was {stored.get('AssetTypeId')!r}"
    content = json.loads(stored["Forms"][_LINK]["Content"])
    assert content == link, f"stored reference-link form was {content!r}, expected {link!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
