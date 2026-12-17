"""put-asset-client-token-reused-for-changed-request-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-asset-client-token-reused-for-changed-request-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK = "amazon::ReferenceLink"
_REUSED = "ClientToken was already used for a different request, or has expired. Use a new ClientToken."


def _delete_asset(glue, asset_id: str):
    def undo() -> None:
        try:
            glue.delete_asset(Identifier=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _refusal(call):
    """``(code, message)`` for a call that must be refused; success fails the check, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the put was applied: description now {answer.get('Description')!r}")


def _settled_description(ctx, glue, asset_id: str, want: str) -> dict:
    """Read the asset until GetAsset shows ``want`` as its description."""
    budget = max(30.0, min(90.0, (ctx.time_left() or 90.0) - 30.0))
    deadline = time.monotonic() + budget
    while True:
        asset = glue.get_asset(Identifier=asset_id)
        if asset.get("Description") == want:
            return asset
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetAsset showed description {asset.get('Description')!r}, not {want!r}, in {budget:.0f}s"
            )
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutAsset replays a reused ClientToken for an identical request, refuses it for a changed one
    and leaves the asset as it was; the token is case-sensitive, so its case variant is a new token.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutAsset.html
    """
    glue = ctx.client("glue")
    asset_id = ctx.unique_name("sim2real-idem-")
    token = f"Idem-{uuid.uuid4().hex[:8]}-Token"
    link = json.dumps({"uri": "https://example.com/catalog/orders.md"})

    def put(description: str, client_token: str) -> dict:
        return glue.put_asset(
            AssetTypeIdentifier=_LINK,
            Identifier=asset_id,
            Name=asset_id,
            Description=description,
            Forms={_LINK: {"FormTypeIdentifier": _LINK, "Content": link}},
            ClientToken=client_token,
        )

    ctx.on_cleanup(_delete_asset(glue, asset_id))
    first = put("orders guide", token)
    assert first["Id"] == asset_id, f"PutAsset answered Id of length {len(first.get('Id', ''))}, not the asked id"
    assert first["Description"] == "orders guide", f"PutAsset answered {first.get('Description')!r}"
    stored = _settled_description(ctx, glue, asset_id, "orders guide")

    replay = put("orders guide", token)
    assert replay["Description"] == "orders guide", f"the replay answered {replay.get('Description')!r}"
    assert replay["CreatedAt"] == first["CreatedAt"], (
        f"the replay answered CreatedAt {replay['CreatedAt']!r}, the first put {first['CreatedAt']!r}"
    )

    got = _refusal(lambda: put("orders guide, revised", token))
    assert got == ("InvalidInputException", _REUSED), f"a reused token on a changed put drew {got!r}"
    after = glue.get_asset(Identifier=asset_id)
    assert after["Description"] == "orders guide", (
        f"the refused put changed the description to {after.get('Description')!r}"
    )
    assert after["CreatedAt"] == stored["CreatedAt"], "the refused put replaced the asset's CreatedAt"

    variant = token.swapcase()
    applied = put("orders guide, revised", variant)
    assert applied["Description"] == "orders guide, revised", (
        f"the case-variant token's put answered {applied.get('Description')!r}"
    )
    final = _settled_description(ctx, glue, asset_id, "orders guide, revised")
    assert final["CreatedAt"] == stored["CreatedAt"], "the update under a new token replaced CreatedAt"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
