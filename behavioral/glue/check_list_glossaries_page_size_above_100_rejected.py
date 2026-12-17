"""list-glossaries-page-size-above-100-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-glossaries-page-size-above-100-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_RANGE = "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
_ABOVE = _RANGE + "Member must have value less than or equal to 100"
_BELOW = _RANGE + "Member must have value greater than or equal to 1"


def _drop_glossary(glue, glossary_id: str):
    def undo() -> None:
        try:
            glue.delete_glossary(Identifier=glossary_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _refused(call):
    """``(code, message)`` for a call that must be refused; an accepted call fails here."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"accepted, listing {len(answer.get('Items', []))} glossaries")


def _listed_ids(glue, page_size: int) -> set[str]:
    """Glossary ids across every page of ListGlossaries at ``page_size``."""
    ids: set[str] = set()
    kwargs = {"MaxResults": page_size}
    for _ in range(20):
        page = glue.list_glossaries(**kwargs)
        assert len(page["Items"]) <= page_size, (
            f"a MaxResults={page_size} page held {len(page['Items'])} glossaries"
        )
        ids.update(item["Id"] for item in page["Items"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListGlossaries at MaxResults={page_size} still paging after 20 pages")


def _until_listed(ctx, glue, glossary_id: str, page_size: int) -> None:
    """Poll the full listing at ``page_size`` until it holds ``glossary_id``."""
    budget = max(30.0, min(90.0, (ctx.time_left() or 90.0) - 30.0))
    deadline = time.monotonic() + budget
    while True:
        if glossary_id in _listed_ids(glue, page_size):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"MaxResults={page_size} never listed the new glossary in {budget:.0f}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGlossaries pages at 1 and at exactly 100 to the check's own glossary, and refuses a page
    size of 101, 1000 or 0 with the range message, the glossary staying listed after each refusal.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListGlossaries.html
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2real-pagesize-")
    made = glue.create_glossary(Name=name, Description="Terms for the page size bound.")
    glossary_id = made["Id"]
    ctx.on_cleanup(_drop_glossary(glue, glossary_id))
    assert made["Name"] == name, f"CreateGlossary answered Name {made.get('Name')!r}, expected {name!r}"

    _until_listed(ctx, glue, glossary_id, 100)
    _until_listed(ctx, glue, glossary_id, 1)

    for size, message in ((101, _ABOVE), (1000, _ABOVE), (0, _BELOW)):
        got = _refused(lambda size=size: unchecked.list_glossaries(MaxResults=size))
        assert got == ("InvalidInputException", message), f"MaxResults={size} drew {got!r}"

    assert glossary_id in _listed_ids(glue, 100), "the glossary left the listing after the refusals"
    kept = glue.get_glossary(Identifier=glossary_id)
    assert kept["Name"] == name, f"GetGlossary answered Name {kept.get('Name')!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
