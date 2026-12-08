"""import-api-keys-reimport-of-a-known-value-overwrites-the-earlier-key."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-reimport-of-a-known-value-overwrites-the-earlier-key"
GROUP = "state-machine"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys_holding(ag, value: str) -> list[dict]:
    """Every API key in the Region whose value is ``value``, read page by page."""
    found = []
    for page in ag.get_paginator("get_api_keys").paginate(includeValues=True):
        found.extend(k for k in page.get("items", []) if k.get("value") == value)
    return found


def _import(ctx, ag, row: str) -> list[str]:
    """Import a one-row CSV and register a delete for every key id it returns."""
    body = f"Name,Key,Description,Enabled\n{row}\n".encode()
    result = ag.import_api_keys(body=body, format="csv", failOnWarnings=True)
    ids = list(result.get("ids") or [])
    for key_id in ids:
        ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    assert result.get("warnings", []) == [], f"import warned: {result!r}"
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Importing a key value that an earlier import already created updates that one key in place:
    the later row's name, description and enabled flag replace the earlier ones and no second key
    holds the value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-file-format.html
    """
    ag = ctx.client("apigateway")
    value = f"reimport{uuid.uuid4().hex}{uuid.uuid4().hex[:8]}"
    first_name = ctx.unique_name("reimport-first-")
    second_name = ctx.unique_name("reimport-second-")

    first_ids = _import(ctx, ag, f"{first_name},{value},first import,TRUE")
    assert len(first_ids) == 1, f"the first import returned {len(first_ids)} ids, expected 1"
    key_id = first_ids[0]
    before = ag.get_api_key(apiKey=key_id, includeValue=True)
    assert (before["name"], before.get("description"), before["enabled"], before["value"]) == (
        first_name, "first import", True, value,
    ), f"the first import stored {before!r}"

    second_ids = _import(ctx, ag, f"{second_name},{value},second import,FALSE")
    assert second_ids == [key_id], (
        f"re-importing the value returned {len(second_ids)} id(s), "
        f"same as the first import's id: {second_ids == [key_id]}"
    )

    after = ag.get_api_key(apiKey=key_id, includeValue=True)
    assert (after["name"], after.get("description"), after["enabled"], after["value"]) == (
        second_name, "second import", False, value,
    ), f"after the re-import the key reads {after!r}"

    holders = _keys_holding(ag, value)
    assert [k["id"] == key_id for k in holders] == [True], (
        f"{len(holders)} key(s) hold the value after two imports; expected only the first key"
    )
    by_first_name = ag.get_api_keys(nameQuery=first_name)["items"]
    assert by_first_name == [], f"the replaced name still lists {len(by_first_name)} key(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
