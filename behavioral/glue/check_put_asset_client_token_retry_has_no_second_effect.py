"""put-asset-client-token-retry-has-no-second-effect."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-asset-client-token-retry-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["glue"]

# The built-in reference-link asset type, and the form of the same name it carries.
_LINK = "amazon::ReferenceLink"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _name_becomes(glue, asset_id: str, want: str) -> dict:
    """GetAsset polled until the asset's Name reads ``want``."""
    deadline = time.monotonic() + 60
    while True:
        got = glue.get_asset(Identifier=asset_id)
        if got.get("Name") == want:
            return got
        assert time.monotonic() < deadline, (
            f"GetAsset never showed Name={want!r}; last read {got.get('Name')!r}"
        )
        time.sleep(2)


def _view(answer: dict) -> dict:
    """The PutAsset answer with form content parsed, so equal JSON compares equal."""
    forms = {k: {"FormTypeId": v.get("FormTypeId"), "Content": json.loads(v.get("Content", "null"))}
             for k, v in answer.get("Forms", {}).items()}
    return {"Id": answer.get("Id"), "Name": answer.get("Name"),
            "Description": answer.get("Description"), "AssetTypeId": answer.get("AssetTypeId"),
            "CreatedAt": answer.get("CreatedAt"), "Forms": forms}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutAsset resent with its first ClientToken and identical parameters answers as the first call
    did and does not write again: a rename made in between survives, while a fresh token rewrites.
    """
    glue = ctx.client("glue")

    asset_id = ctx.unique_name("sim2real-ledger-")
    original = "quarterly ledger"
    request = {
        "AssetTypeIdentifier": _LINK, "Identifier": asset_id, "Name": original,
        "Description": "ledger owned by finance",
        "Forms": {_LINK: {"FormTypeIdentifier": _LINK,
                          "Content": json.dumps({"uri": "https://example.com/ledger/q3"})}},
    }
    token = ctx.unique_name("put-")
    first = glue.put_asset(ClientToken=token, **request)
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id),
                             "EntityNotFoundException"))
    assert first["Id"] == asset_id and first["Name"] == original, (
        f"the first PutAsset answered Id/Name {(first.get('Id'), first.get('Name'))!r}"
    )

    renamed = "renamed ledger"
    glue.update_asset(Identifier=asset_id, Name=renamed)
    _name_becomes(glue, asset_id, renamed)

    retry = glue.put_asset(ClientToken=token, **request)
    assert _view(retry) == _view(first), (
        f"the retried PutAsset answered {_view(retry)!r}, not the first answer {_view(first)!r}"
    )
    after_retry = glue.get_asset(Identifier=asset_id)
    assert after_retry.get("Name") == renamed, (
        f"the retry with the first token wrote again: Name is {after_retry.get('Name')!r}, "
        f"expected the intervening {renamed!r}"
    )

    glue.put_asset(ClientToken=ctx.unique_name("put-"), **request)
    rewritten = _name_becomes(glue, asset_id, original)
    assert rewritten.get("CreatedAt") == after_retry.get("CreatedAt"), (
        f"a fresh-token PutAsset changed CreatedAt from {after_retry.get('CreatedAt')!r} to "
        f"{rewritten.get('CreatedAt')!r}; it updates the asset, it does not recreate it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
