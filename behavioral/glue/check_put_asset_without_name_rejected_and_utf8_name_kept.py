"""put-asset-without-name-rejected-and-utf8-name-kept."""
from __future__ import annotations

import json
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-asset-without-name-rejected-and-utf8-name-kept"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
# Two-, three- and four-byte UTF-8 sequences, so a byte-level mangling shows in the read-back.
_UTF8_NAME = "Données clés 客户数据 \U0001f4ca übersicht"


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes that mean the resource is already gone are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutAsset without a Name is refused and creates nothing; the same request carrying a multi-byte
    UTF-8 Name creates the asset, and GetAsset returns that Name character for character.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    asset_id = ctx.unique_name("sim2real-noname-")
    forms = {_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": "https://example.com/n"})}}
    # Registered before either put: a target that wrongly accepts the nameless put still gets cleaned.
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id), "EntityNotFoundException"))

    code, message = _refused(lambda: raw.put_asset(
        AssetTypeIdentifier=_LINK, Identifier=asset_id, Forms=forms, ClientToken=str(uuid.uuid4()),
    ))
    assert (code, message) == (
        "InvalidInputException",
        "1 validation error detected: Value at 'name' failed to satisfy constraint: Member must not be null",
    ), (
        f"PutAsset without Name answered {(code, message)!r}"
    )
    absent_code, absent_message = _refused(lambda: glue.get_asset(Identifier=asset_id))
    assert absent_code == "EntityNotFoundException", (
        f"after the refused put, GetAsset on its identifier answered {absent_code!r}"
    )
    assert absent_message.replace(asset_id, "<identifier>") == "Asset not found: <identifier>", (
        f"the not-found message, identifier masked, was {absent_message.replace(asset_id, '<identifier>')!r}"
    )

    put = glue.put_asset(
        AssetTypeIdentifier=_LINK, Identifier=asset_id, Name=_UTF8_NAME, Forms=forms,
        ClientToken=str(uuid.uuid4()),
    )
    assert put["Name"] == _UTF8_NAME, f"PutAsset echoed Name {put['Name']!r}"

    got = glue.get_asset(Identifier=asset_id)
    assert got["Id"] == asset_id, f"GetAsset Id was {got['Id']!r}"
    assert got["Name"] == _UTF8_NAME, f"GetAsset Name was {got['Name']!r}, expected {_UTF8_NAME!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
