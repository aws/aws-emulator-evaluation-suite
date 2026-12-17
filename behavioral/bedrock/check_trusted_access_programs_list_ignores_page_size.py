"""trusted-access-programs-list-ignores-page-size."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "trusted-access-programs-list-ignores-page-size"
GROUP = "pagination"
SERVICES = ["bedrock"]


def _program_ids(resp: dict) -> list[str]:
    return [p["programId"] for p in resp["programSummaries"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTrustedAccessPrograms at maxResults=1 returns the same programs as an unsized call over
    a listing of more than one program, with no nextToken on either call.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html
    """
    bedrock = ctx.client("bedrock")
    unsized = bedrock.list_trusted_access_programs()
    one = bedrock.list_trusted_access_programs(maxResults=1)

    assert "nextToken" not in unsized and "nextToken" not in one, (
        f"nextToken present: unsized={'nextToken' in unsized}, maxResults=1={'nextToken' in one}"
    )
    full = _program_ids(unsized)
    assert len(full) > 1, (
        f"the unsized listing held {len(full)} programs; a page size of one cannot be told "
        "apart from the full listing with fewer than two"
    )
    sized = _program_ids(one)
    assert sized == full, f"maxResults=1 returned {sized!r}, unsized returned {full!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
