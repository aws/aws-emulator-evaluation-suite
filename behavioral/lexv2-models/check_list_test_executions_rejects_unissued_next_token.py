"""list-test-executions-rejects-unissued-next-token."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-test-executions-rejects-unissued-next-token"
GROUP = "test-workbench-paging"
SERVICES = ["lexv2-models"]

_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _refusal(call):
    """(code, message, status) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err["Message"], status
    raise AssertionError(f"a page token the service never issued was accepted: {answer!r}")


def _served(answer, when):
    """The (id, status) rows of a served page of at most one, each id shape-checked."""
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the tokenless listing {when} carried HTTP {status!r}"
    assert "testExecutions" in answer, f"the listing {when} has no testExecutions: {answer!r}"
    page = answer["testExecutions"]
    assert len(page) <= 1, f"maxResults=1 served {len(page)} executions {when}"
    rows = []
    for item in page:
        ident = item.get("testExecutionId")
        assert isinstance(ident, str) and _ID.fullmatch(ident), (
            f"an execution listed {when} carries testExecutionId {ident!r}"
        )
        rows.append((ident, item.get("testExecutionStatus")))
    return rows


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTestExecutions refuses a nextToken it never issued with ValidationException,
    while the same request without the token is served with the same first page before and after.
    """
    lex = ctx.client("lexv2-models")
    sort = {"attribute": "CreationDateTime", "order": "Descending"}

    # Legal neighbour first: the identical request without a token is served.
    first = _served(lex.list_test_executions(maxResults=1, sortBy=sort), "before the refusal")

    forged = base64.b64encode(
        ctx.unique_name("sim2real-never-issued-").encode()
    ).decode()
    code, message, status = _refusal(
        lambda: lex.list_test_executions(maxResults=1, sortBy=sort, nextToken=forged)
    )
    assert (code, message) == ("ValidationException", "The request contains an invalid next token"), (
        f"an unissued nextToken was refused with {(code, message)!r}"
    )
    assert status == 400, f"the refusal carried HTTP {status!r}, expected 400"

    # The refusal changes nothing: the tokenless request serves the same first page again.
    again = _served(lex.list_test_executions(maxResults=1, sortBy=sort), "after the refusal")
    assert again == first, f"the first page changed across the refusal: {first!r} then {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
