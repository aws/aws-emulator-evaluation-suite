"""create-glossary-term-repeated-client-token-refused-as-duplicate-name."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-term-repeated-client-token-refused-as-duplicate-name"
GROUP = "idempotency"
SERVICES = ["glue"]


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


def _terms(glue, glossary_id: str) -> list[dict]:
    """Every term of one glossary, across pages."""
    out: list[dict] = []
    kwargs = {"GlossaryIdentifier": glossary_id}
    while True:
        resp = glue.list_glossary_terms(**kwargs)
        out.extend(resp["Items"])
        if not resp.get("NextToken"):
            return out
        kwargs["NextToken"] = resp["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossaryTerm repeated with the same ClientToken and parameters is refused as a
    duplicate term name, not replayed; the glossary keeps one term and another name succeeds.
    """
    glue = ctx.client("glue")
    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-idem-gloss-"),
                                    Description="repeated term subject")
    gid = glossary["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=gid),
                             "EntityNotFoundException"))

    params = {"GlossaryIdentifier": gid, "Name": "ShipmentWeight",
              "ShortDescription": "Gross weight of one shipment",
              "ClientToken": str(uuid.uuid4())}
    first = glue.create_glossary_term(**params)
    ctx.on_cleanup(_teardown(lambda tid=first["Id"]: glue.delete_glossary_term(Identifier=tid),
                             "EntityNotFoundException"))

    try:
        again = glue.create_glossary_term(**params)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        if again.get("Id") != first["Id"]:
            ctx.on_cleanup(_teardown(
                lambda tid=again["Id"]: glue.delete_glossary_term(Identifier=tid),
                "EntityNotFoundException"))
        raise AssertionError(f"the repeated CreateGlossaryTerm succeeded: {again!r}")
    code, message = got
    shaped = (code, message.replace(gid, "<glossary id>"))
    assert shaped == (
        "AlreadyExistsException",
        "A glossary term with name 'ShipmentWeight' already exists in glossary '<glossary id>'.",
    ), f"the repeated request was answered with {shaped!r}"

    read = glue.get_glossary_term(Identifier=first["Id"])
    assert (read["Name"], read["ShortDescription"], read["GlossaryId"]) == (
        "ShipmentWeight", "Gross weight of one shipment", gid
    ), f"GetGlossaryTerm returned {read!r}"
    held = sorted((t.get("Name"), t["Id"] == first["Id"]) for t in _terms(glue, gid))
    assert held == [("ShipmentWeight", True)], (
        f"after the refusal the glossary holds (name, is-first-term) {held!r}"
    )

    other = glue.create_glossary_term(GlossaryIdentifier=gid, Name="ShipmentVolume",
                                      ClientToken=str(uuid.uuid4()))
    ctx.on_cleanup(_teardown(lambda tid=other["Id"]: glue.delete_glossary_term(Identifier=tid),
                             "EntityNotFoundException"))
    names = sorted(t.get("Name") for t in _terms(glue, gid))
    assert names == ["ShipmentVolume", "ShipmentWeight"], (
        f"after a create under another name the glossary holds {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
