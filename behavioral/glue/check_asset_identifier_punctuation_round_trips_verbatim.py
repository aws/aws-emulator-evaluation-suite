"""asset-identifier-punctuation-round-trips-verbatim."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-identifier-punctuation-round-trips-verbatim"
GROUP = "business-context"
SERVICES = ["glue"]

_LINK_TYPE = "amazon::ReferenceLink"
_RESOURCE_FORM = "catalog::Resource"
_NOT_FOUND = "EntityNotFoundException"
_NESTED_TAIL = ":docs/guide.v2_final"
_NESTED_NOT_FOUND = "Asset not found: {base}" + _NESTED_TAIL


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The error of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _assert_asset_not_found(error: dict, base: str, what: str) -> None:
    """The nested asset's not-found refusal: its code, and its message from the fixed template filled with the base."""
    code, message = error["Code"], error["Message"]
    assert code == _NOT_FOUND, f"{what} gave code {code!r}, expected {_NOT_FOUND!r}"
    assert message == _NESTED_NOT_FOUND.format(base=base), (
        f"{what} gave message {message.replace(base, '<base>')!r}, expected {_NESTED_NOT_FOUND.format(base='<base>')!r}"
    )


def _read_when(read, ok, what: str, budget_s: float = 30.0):
    """Repeat ``read()`` until ``ok`` accepts it, a not-found answer counting as a read; any other refusal raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            value = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
            value = exc.response["Error"]
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _put_link(glue, ident: str, name: str, uri: str):
    return glue.put_asset(
        AssetTypeIdentifier=_LINK_TYPE,
        Identifier=ident,
        Name=name,
        Forms={_LINK_TYPE: {"FormTypeIdentifier": _LINK_TYPE, "Content": json.dumps({"uri": uri})}},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An asset identifier carrying colons, slashes, dots, underscores and a hash comes back from
    GetAsset as the exact Id it was stored under, the asset's resource form carries its name, and
    deleting one such asset leaves its sibling readable.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-assetid-")
    nested = f"{base}{_NESTED_TAIL}"
    hashed = f"{base}-notes#section_3"
    targets = {
        nested: ("orders guide", "https://example.com/guides/orders.md"),
        hashed: ("orders notes", "https://example.com/guides/orders-notes.md"),
    }

    for ident, (name, uri) in targets.items():
        put = _put_link(glue, ident, name, uri)
        ctx.on_cleanup(_teardown(lambda i=ident: glue.delete_asset(Identifier=i), _NOT_FOUND))
        assert put["Id"] == ident, f"PutAsset answered Id {put['Id']!r}, expected the identifier {ident!r}"

    for ident, (name, uri) in targets.items():
        got = _read_when(
            lambda i=ident: glue.get_asset(Identifier=i),
            lambda v: "Id" in v,
            f"GetAsset of {ident!r} returning the asset",
        )
        assert got["Id"] == ident, f"GetAsset returned Id {got['Id']!r}, expected {ident!r}"
        assert got["Name"] == name, f"GetAsset returned Name {got.get('Name')!r}, expected {name!r}"
        assert got["AssetTypeId"] == _LINK_TYPE, (
            f"GetAsset returned AssetTypeId {got.get('AssetTypeId')!r}, expected {_LINK_TYPE!r}"
        )
        link = json.loads(got["Forms"][_LINK_TYPE]["Content"])
        assert link == {"uri": uri}, f"the reference link form read back as {link!r}, expected uri {uri!r}"
        resource = json.loads(got["Forms"][_RESOURCE_FORM]["Content"])
        assert resource.get("name") == name, (
            f"the {_RESOURCE_FORM} form read back as {resource!r}, expected it to carry name {name!r}"
        )

    glue.delete_asset(Identifier=nested)
    gone = _read_when(
        lambda: glue.get_asset(Identifier=nested),
        lambda v: v.get("Code") == _NOT_FOUND,
        f"GetAsset of the deleted {nested!r} answering not found",
    )
    _assert_asset_not_found(gone, base, "GetAsset of the deleted asset")
    _assert_asset_not_found(
        _refusal(lambda: glue.get_asset(Identifier=nested)), base, "a second GetAsset of the deleted asset"
    )

    sibling = glue.get_asset(Identifier=hashed)
    assert sibling["Id"] == hashed, (
        f"after deleting its sibling, GetAsset of {hashed!r} returned Id {sibling.get('Id')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
