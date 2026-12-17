"""update-asset-client-token-retry-has-no-second-effect."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-client-token-retry-has-no-second-effect"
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


def _settles(glue, asset_id: str, name: str, description: str) -> dict:
    """GetAsset polled until the asset reads ``name`` and ``description``."""
    deadline = time.monotonic() + 60
    while True:
        got = glue.get_asset(Identifier=asset_id)
        if (got.get("Name"), got.get("Description")) == (name, description):
            return got
        assert time.monotonic() < deadline, (
            f"GetAsset never showed {(name, description)!r}; last read "
            f"{(got.get('Name'), got.get('Description'))!r}"
        )
        time.sleep(2)


def _fields(answer: dict) -> dict:
    return {k: answer.get(k) for k in ("Id", "Name", "Description", "UpdatedAt")}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAsset resent with its first ClientToken and identical parameters echoes the first call's
    name and description and writes nothing: a later edit survives it, while a fresh token applies.
    """
    glue = ctx.client("glue")

    asset_id = ctx.unique_name("sim2real-runbook-")
    glue.put_asset(
        AssetTypeIdentifier=_LINK, Identifier=asset_id, Name="runbook draft",
        Description="first draft",
        Forms={_LINK: {"FormTypeIdentifier": _LINK,
                       "Content": json.dumps({"uri": "https://example.com/runbooks/oncall"})}},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_asset(Identifier=asset_id),
                             "EntityNotFoundException"))

    token = ctx.unique_name("upd-")
    edit = {"Identifier": asset_id, "Name": "runbook reviewed", "Description": "reviewed once"}
    first = glue.update_asset(ClientToken=token, **edit)
    _settles(glue, asset_id, edit["Name"], edit["Description"])

    glue.update_asset(ClientToken=ctx.unique_name("upd-"), Identifier=asset_id,
                      Name="runbook published", Description="published")
    before_retry = _settles(glue, asset_id, "runbook published", "published")

    retry = glue.update_asset(ClientToken=token, **edit)
    replayed = {k: retry.get(k) for k in ("Id", "Name", "Description")}
    assert replayed == {k: first.get(k) for k in ("Id", "Name", "Description")}, (
        f"the retried UpdateAsset answered {replayed!r}, not the first call's {_fields(first)!r}"
    )
    after_retry = glue.get_asset(Identifier=asset_id)
    stored = (after_retry.get("Name"), after_retry.get("Description"), after_retry.get("UpdatedAt"))
    held = (before_retry.get("Name"), before_retry.get("Description"),
            before_retry.get("UpdatedAt"))
    assert stored == held, (
        f"the retry with the first token wrote again: the asset went from {held!r} to {stored!r}"
    )

    glue.update_asset(ClientToken=ctx.unique_name("upd-"), **edit)
    _settles(glue, asset_id, edit["Name"], edit["Description"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
