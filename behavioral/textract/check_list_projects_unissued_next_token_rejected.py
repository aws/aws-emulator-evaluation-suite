"""list-projects-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-projects-unissued-next-token-rejected'
GROUP = 'projects'
SERVICES = ['textract']

_CONFIG = {
    "BoundingBox": {"State": "ENABLED"},
    "Granularity": {"Types": ["PAGE"]},
    "OutputFormat": {
        "TextFormat": {"Types": ["PLAIN_TEXT"]},
        "AdditionalFileFormat": {"State": "DISABLED"},
    },
}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call()`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _first_token(ctx, tx, wanted: set):
    """A one-item first page's NextToken and ids, once every ``wanted`` project is listed."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        seen, token, first = set(), None, None
        for _ in range(300):
            page = tx.list_projects(MaxResults=1, **({"NextToken": token} if token else {}))
            ids = [p["ProjectArn"] for p in page["Projects"]]
            seen |= set(ids)
            token = page.get("NextToken")
            if first is None:
                first = (token, ids)
            if not token:
                break
        if wanted <= seen:
            return first
        if time.monotonic() > deadline:
            raise AssertionError(f"own projects not all listed in {cap:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListProjects refuses a well-formed NextToken it never issued with
    InvalidParameterException, while the token it issued pages through the rest without
    repeating the first page.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_ListProjects.html
    """
    tx = ctx.client("textract")
    own = set()
    for i in range(2):
        arn = tx.create_project(
            ProjectName=ctx.unique_name(f"sim2real-tokproj{i}-"),
            ExtractionConfiguration=_CONFIG,
            Tags={"sim2real": CHECK},
        )["ProjectArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: tx.delete_project(ProjectArn=a), "ResourceNotFoundException")
        )
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}:project/[a-zA-Z0-9-]{{12,36}}",
            arn,
        ), f"project {i} came back with ARN shape {arn!r}"
        own.add(arn)

    issued, first_ids = _first_token(ctx, tx, own)
    assert len(first_ids) == 1, f"a MaxResults=1 first page held {first_ids!r}"
    assert isinstance(issued, str) and 1 <= len(issued) <= 2048, (
        f"a one-item first page over two or more projects carried NextToken {issued!r}"
    )

    forged = "sim2real" + uuid.uuid4().hex
    assert forged != issued, "the made-up token equals the issued one"
    got = _refusal(lambda: tx.list_projects(MaxResults=1, NextToken=forged))
    assert got == ("InvalidParameterException", "Request has invalid parameters"), (
        f"an unissued NextToken was refused with {got!r}"
    )

    rest, token = [], issued
    for _ in range(300):
        page = tx.list_projects(MaxResults=1, NextToken=token)
        ids = [p["ProjectArn"] for p in page["Projects"]]
        assert len(ids) <= 1, f"a MaxResults=1 page past the first held {ids!r}"
        rest += ids
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError("ListProjects kept returning a NextToken for 300 pages")
    assert rest, "the issued token returned no further project"
    walk = first_ids + rest
    assert len(walk) == len(set(walk)), f"the issued token's walk repeated a project: {walk!r}"
    assert own <= set(walk), (
        f"the first page and the pages from the issued token missed own projects {own - set(walk)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
