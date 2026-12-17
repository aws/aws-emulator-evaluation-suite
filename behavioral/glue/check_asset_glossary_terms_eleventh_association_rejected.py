"""asset-glossary-terms-eleventh-association-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-glossary-terms-eleventh-association-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

# AWS-defined asset type; the Data Catalog offers no call that creates asset types.
_KIND = "amazon::ReferenceLink"
# Glossary and glossary term ids: 1-36 lowercase alphanumerics.
_ID = re.compile(r"[a-z0-9]{1,36}")


def _undo(call, *gone: str):
    """Teardown wrapper: swallow only the resource's own not-found codes."""

    def _go() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _go


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_glossary(glue, glossary: str) -> None:
    """Delete the glossary, waiting out the ConflictException its just-deleted terms still cause."""
    pause = 2.0
    for attempt in range(10):
        try:
            glue.delete_glossary(Identifier=glossary)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "EntityNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _unlink_all(glue, asset_id: str) -> None:
    """Remove every term association before the asset and terms are deleted."""
    try:
        held = list(glue.get_asset(Identifier=asset_id).get("GlossaryTerms") or [])
        if held:
            glue.disassociate_glossary_terms(AssetIdentifier=asset_id, GlossaryTermIdentifiers=held)
    except ClientError as err:
        if err.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _linked(glue, asset_id: str) -> set[str]:
    return set(glue.get_asset(Identifier=asset_id).get("GlossaryTerms") or [])


def _until_linked(glue, asset_id: str, want: set[str], extra: str, dropped: str) -> set[str]:
    """Re-read the asset's terms until they equal ``want``; raise with the last read after 60 s."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = _linked(glue, asset_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the asset never held the expected {len(want)} terms; last read held {len(seen)}, "
                f"11th present: {extra in seen}, removed one present: {dropped in seen}"
            )
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An asset holds at most 10 directly associated glossary terms: an 11th is refused and the
    asset keeps exactly its 10, and once one is removed the same 11th term associates.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-business-glossaries.html
    """
    glue = ctx.client("glue")

    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-cap-gloss-"))["Id"]
    ctx.on_cleanup(lambda: _drop_glossary(glue, glossary))
    assert _ID.fullmatch(glossary), f"CreateGlossary returned an Id of length {len(glossary)} off the id shape"

    terms: list[str] = []
    for n in range(11):
        tid = glue.create_glossary_term(GlossaryIdentifier=glossary, Name=f"cap term {n:02d}")["Id"]
        ctx.on_cleanup(
            _undo(lambda t=tid: glue.delete_glossary_term(Identifier=t), "EntityNotFoundException")
        )
        assert _ID.fullmatch(tid), f"CreateGlossaryTerm returned an Id of length {len(tid)} off the id shape"
        terms.append(tid)
    first_ten, extra = terms[:10], terms[10]
    dropped = first_ten[0]
    assert len(set(terms)) == 11, f"11 creates returned {len(set(terms))} distinct term ids"

    asset = ctx.unique_name("sim2real-cap-asset-")
    glue.put_asset(
        AssetTypeIdentifier=_KIND,
        Identifier=asset,
        Name=asset,
        Forms={_KIND: {"FormTypeIdentifier": _KIND,
                       "Content": json.dumps({"uri": "https://example.com/terms-cap"})}},
    )
    ctx.on_cleanup(_undo(lambda: glue.delete_asset(Identifier=asset), "EntityNotFoundException"))
    ctx.on_cleanup(lambda: _unlink_all(glue, asset))
    fresh = _linked(glue, asset)
    assert fresh == set(), f"a new asset already carried {len(fresh)} glossary terms"

    glue.associate_glossary_terms(AssetIdentifier=asset, GlossaryTermIdentifiers=first_ten[:6])
    full = glue.associate_glossary_terms(AssetIdentifier=asset, GlossaryTermIdentifiers=first_ten[6:])
    assert set(full["GlossaryTerms"]) == set(first_ten), (
        f"the second associate reported {len(full['GlossaryTerms'])} terms, not the 10 now linked"
    )
    _until_linked(glue, asset, set(first_ten), extra, dropped)

    got = _refused(lambda: glue.associate_glossary_terms(
        AssetIdentifier=asset, GlossaryTermIdentifiers=[extra]))
    assert got == (
        "InvalidInputException", "Cannot exceed 10 associated glossary terms per asset"), f"an 11th association answered {got!r}"
    after = _linked(glue, asset)
    assert after == set(first_ten), (
        f"after the refused 11th the asset holds {len(after)} terms; 11th present: {extra in after}"
    )

    left = glue.disassociate_glossary_terms(AssetIdentifier=asset, GlossaryTermIdentifiers=[dropped])
    assert set(left["GlossaryTerms"]) == set(first_ten[1:]), (
        f"disassociating one left {len(left['GlossaryTerms'])} terms, expected 9"
    )
    # A converged read after the removal holds 9 terms without the 11th: the refused one never landed.
    _until_linked(glue, asset, set(first_ten[1:]), extra, dropped)
    glue.associate_glossary_terms(AssetIdentifier=asset, GlossaryTermIdentifiers=[extra])
    _until_linked(glue, asset, set(first_ten[1:]) | {extra}, extra, dropped)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
