"""get-asset-type-never-created-id-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-type-never-created-id-rejected"
GROUP = "not-found"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; an answer instead raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but answered {answer!r}")


def _all_types(glue) -> dict[str, str]:
    """Every asset type ListAssetTypes pages through, Id -> Name."""
    found: dict[str, str] = {}
    token = None
    for _ in range(50):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_asset_types(**kwargs)
        for item in page.get("Items", []):
            found[item["Id"]] = item["Name"]
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListAssetTypes still paging after 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAssetType of an id in a listed type's namespace that no asset type has is refused with
    EntityNotFoundException naming that id, while the listed type itself resolves to its Name.
    """
    glue = ctx.client("glue")

    types = _all_types(glue)
    assert types, "ListAssetTypes returned no asset types to resolve"
    known_id = min(types)
    assert "::" in known_id, f"a listed asset type id has no '::' namespace separator: {known_id!r}"

    got = glue.get_asset_type(Identifier=known_id)
    assert (got.get("Id"), got.get("Name")) == (known_id, types[known_id]), (
        f"GetAssetType of a listed type returned Id/Name {got.get('Id')!r}/{got.get('Name')!r}, "
        f"expected {known_id!r}/{types[known_id]!r}"
    )

    namespace = known_id.split("::", 1)[0]
    absent_id = f"{namespace}::Absent{uuid.uuid4().hex}"
    assert absent_id not in types, "the never-created asset type id is already listed"
    code, message = _refusal(lambda: glue.get_asset_type(Identifier=absent_id))
    assert code == "EntityNotFoundException" and absent_id in message, (
        f"GetAssetType of an id never created was refused with {(code, message)!r}"
    )
    assert message.startswith("Asset type ") and message.endswith(" not found."), (
        f"GetAssetType of an id never created was refused with {(code, message)!r}"
    )

    again = glue.get_asset_type(Identifier=known_id)
    assert again.get("Name") == types[known_id], (
        f"after the refused read the listed type reads Name {again.get('Name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
