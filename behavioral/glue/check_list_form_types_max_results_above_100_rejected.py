"""list-form-types-max-results-above-100-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-form-types-max-results-above-100-rejected"
GROUP = "validation"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return run_undo


def _lists_own(glue, page_size: int, name: str, deadline: float) -> bool:
    """Whether paging ListFormTypes at ``page_size`` reaches ``name`` before ``deadline``."""
    token = None
    while True:
        kwargs = {"MaxResults": page_size, **({"NextToken": token} if token else {})}
        page = glue.list_form_types(**kwargs)
        if name in {item["Name"] for item in page["Items"]}:
            return True
        token = page.get("NextToken")
        if time.monotonic() >= deadline:
            return False
        if not token:
            time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFormTypes accepts MaxResults of 1 and of 100, listing the caller's form type at either, and
    refuses 101, 1000 and 0 with the range violation it names; no page size is asserted.
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))
    name = "Sim2real" + uuid.uuid4().hex[:12]
    glue.put_form_type(Name=name, Schema=f"structure {name} {{ label: String }}")
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_form_type(Identifier=name)))

    prefix = "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
    above = prefix + "Member must have value less than or equal to 100"
    got = _refusal(lambda: glue.list_form_types(MaxResults=101))
    assert got == ("InvalidInputException", above), f"MaxResults=101 gave {got!r}"
    got = _refusal(lambda: glue.list_form_types(MaxResults=1000))
    assert got == ("InvalidInputException", above), f"MaxResults=1000 gave {got!r}"
    below = prefix + "Member must have value greater than or equal to 1"
    got = _refusal(lambda: unchecked.list_form_types(MaxResults=0))
    assert got == ("InvalidInputException", below), f"MaxResults=0 gave {got!r}"

    for size in (100, 1):
        deadline = time.monotonic() + min(60.0, ctx.time_left())
        assert _lists_own(glue, size, name, deadline), (
            f"ListFormTypes at MaxResults={size} never listed the created form type"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
