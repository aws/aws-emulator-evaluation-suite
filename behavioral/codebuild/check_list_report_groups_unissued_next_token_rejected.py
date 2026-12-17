"""list-report-groups-unissued-next-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-report-groups-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["codebuild"]

_UNISSUED = "sim2real-never-issued-page-token"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the report group's own not-found code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListReportGroups refuses a nextToken it never issued with InvalidInputException.

    The token it did issue still reads the next page, so only the forged token is refused.
    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ListReportGroups.html
    """
    cb = ctx.client("codebuild")
    base = ctx.unique_name("sim2real-rgtoken-")

    for suffix in ("a", "b"):
        name = f"{base}-{suffix}"
        arn = cb.create_report_group(
            name=name,
            type="TEST",
            exportConfig={"exportConfigType": "NO_EXPORT"},
            tags=[{"key": "sim2real", "value": base}],
        )["reportGroup"]["arn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: cb.delete_report_group(arn=a), "ResourceNotFoundException")
        )
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:codebuild:{re.escape(ctx.region)}:{ctx.account}"
            rf":report-group/{re.escape(name)}",
            arn,
        ), f"CreateReportGroup arn {arn!r} is not the {name!r} ARN"

    # Positive control: with two groups, a one-item page issues a token that reads the next page.
    first = cb.list_report_groups(maxResults=1, sortBy="NAME", sortOrder="ASCENDING")
    issued = first.get("nextToken")
    assert isinstance(issued, str) and issued, f"a one-item page carried no nextToken: {first!r}"
    assert issued != _UNISSUED, "the issued token must differ from the forged one"

    got = _refusal(
        lambda: cb.list_report_groups(
            maxResults=1, sortBy="NAME", sortOrder="ASCENDING", nextToken=_UNISSUED
        )
    )
    assert got == ("InvalidInputException", "Invalid continuation token specified."), (
        f"an unissued nextToken must be refused as InvalidInputException, got {got!r}"
    )

    second = cb.list_report_groups(
        maxResults=1, sortBy="NAME", sortOrder="ASCENDING", nextToken=issued
    )
    page = second.get("reportGroups", [])
    assert len(page) == 1 and page != first["reportGroups"], (
        f"the issued token must read a different one-item page after the refusal; first "
        f"{first['reportGroups']!r}, second {page!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
