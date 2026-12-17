"""get-asset-returns-a-1087-character-identifier-whole."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-returns-a-1087-character-identifier-whole"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
_MAX_ID = 1087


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


def _link_form(uri: str) -> dict:
    return {_LINK: {"FormTypeIdentifier": _LINK, "Content": json.dumps({"uri": uri})}}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An asset identifier of exactly 1087 characters is stored and returned whole by GetAsset, and
    a read with that identifier plus one character finds no asset rather than matching a prefix.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")

    stem = ctx.unique_name("sim2real-longid-") + "/"
    long_id = stem + "p" * (_MAX_ID - len(stem))
    assert len(long_id) == _MAX_ID, f"built an identifier of {len(long_id)} characters"

    put = glue.put_asset(
        AssetTypeIdentifier=_LINK,
        Identifier=long_id,
        Name="long identifier link",
        Forms=_link_form("https://example.com/long-identifier"),
        ClientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=long_id), "EntityNotFoundException"))
    assert put["Id"] == long_id, f"PutAsset returned an Id of {len(put['Id'])} characters, not the one sent"

    got = glue.get_asset(Identifier=long_id)
    assert got["Id"] == long_id, (
        f"GetAsset returned an Id of {len(got['Id'])} characters; the {_MAX_ID}-character one was sent"
    )
    assert got["Name"] == "long identifier link", f"GetAsset Name was {got['Name']!r}"
    assert got["AssetTypeId"] == _LINK, f"GetAsset AssetTypeId was {got['AssetTypeId']!r}"
    stored = json.loads(got["Forms"][_LINK]["Content"])
    assert stored == {"uri": "https://example.com/long-identifier"}, f"the link form read back as {stored!r}"

    over = long_id + "p"
    # A read names no stored asset under the longer identifier: the 1087-character one is not matched.
    code, message = _refused(lambda: glue.get_asset(Identifier=over))
    assert code == "EntityNotFoundException", (
        f"GetAsset with the {len(over)}-character identifier answered {code!r}"
    )
    # The identifier is the request's own, so it is swapped for a placeholder before the exact compare.
    assert message.replace(over, "<identifier>") == "Asset not found: <identifier>", (
        f"the not-found message of {len(message)} characters is not the one naming the {len(over)}-character identifier"
    )

    again = glue.get_asset(Identifier=long_id)
    assert again["Id"] == long_id, "the stored asset was no longer readable after the over-long read"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
