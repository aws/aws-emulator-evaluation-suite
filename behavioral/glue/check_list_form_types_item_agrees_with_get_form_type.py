"""list-form-types-item-agrees-with-get-form-type."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-form-types-item-agrees-with-get-form-type"
GROUP = "business-context"
SERVICES = ["glue"]


def _drop_form_type(glue, identifier: str):
    def undo() -> None:
        try:
            glue.delete_form_type(Identifier=identifier)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _listed(glue, identifier: str):
    """Every ListFormTypes page followed to its end; the items whose Id is ``identifier``."""
    found, token = [], None
    for _ in range(200):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_form_types(**kwargs)
        found.extend(item for item in page["Items"] if item.get("Id") == identifier)
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListFormTypes still returned a NextToken after 200 pages")


def _wait_listed(glue, identifier: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(glue, identifier)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"form type {identifier!r} never appeared in ListFormTypes")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom form type's ListFormTypes summary carries the same Id, Name and UpdatedAt as
    GetFormType returns for it, so a catalog browser and a detail read never disagree.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    name = f"Sim2realFormAgree{uuid.uuid4().hex[:12]}"
    schema = f"structure {name} {{\n    steward: String\n    tier: Integer\n}}"

    put = glue.put_form_type(Name=name, Schema=schema)
    ctx.on_cleanup(_drop_form_type(glue, name))
    assert put["Id"] == name, f"PutFormType returned Id {put.get('Id')!r}, expected {name!r}"

    listed = _wait_listed(glue, name)
    assert len(listed) == 1, f"ListFormTypes returned {len(listed)} items with Id {name!r}: {listed!r}"
    item = listed[0]

    got = glue.get_form_type(Identifier=name)
    assert got["Id"] == item["Id"] == name, (
        f"Id differs: list {item.get('Id')!r}, get {got.get('Id')!r}, expected {name!r}"
    )
    assert got["Name"] == item["Name"] == name, (
        f"Name differs: list {item.get('Name')!r}, get {got.get('Name')!r}, expected {name!r}"
    )
    assert "UpdatedAt" in item, f"the custom form type's list summary carries no UpdatedAt: {item!r}"
    assert "UpdatedAt" in got, f"GetFormType for a custom form type carries no UpdatedAt: {got!r}"
    assert got["UpdatedAt"] == item["UpdatedAt"], (
        f"UpdatedAt differs: list {item['UpdatedAt']!r}, get {got['UpdatedAt']!r}"
    )
    assert "steward" in got["Schema"], f"GetFormType Schema lost the steward member: {got['Schema']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
