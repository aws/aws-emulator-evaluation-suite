"""list-usage-profiles-page-size-above-25-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-usage-profiles-page-size-above-25-rejected'
GROUP = 'usage-profiles'
SERVICES = ['glue']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _names_at(glue, page_size: int) -> set[str]:
    """Every profile name ListUsageProfiles returns at ``page_size``, each page within that size."""
    names: set[str] = set()
    kwargs: dict = {"MaxResults": page_size}
    for _ in range(40):
        resp = glue.list_usage_profiles(**kwargs)
        page = resp.get("Profiles", [])
        assert len(page) <= page_size, (
            f"MaxResults={page_size} served a page of {len(page)} profiles"
        )
        names.update(p["Name"] for p in page)
        if not resp.get("NextToken"):
            return names
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError("ListUsageProfiles kept returning a NextToken after 40 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUsageProfiles serves pages of up to 25 profiles and refuses MaxResults 26,
    so a page size one past the bound fails instead of being clamped.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-glueupg-")
    glue.create_usage_profile(
        Name=name, Description="page size bound",
        Configuration={"SessionConfiguration": {
            "workerType": {"DefaultValue": "G.1X", "AllowedValues": ["G.1X"]},
            "numberOfWorkers": {"DefaultValue": "2", "MinValue": "2", "MaxValue": "3"},
        }},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_usage_profile(Name=name),
                             "EntityNotFoundException"))

    deadline = time.monotonic() + 60
    listed = _names_at(glue, 25)
    while name not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _names_at(glue, 25)
    assert name in listed, f"MaxResults=25 listed {len(listed)} profile(s) without the new one"

    got = _refusal(lambda: glue.list_usage_profiles(MaxResults=26))
    assert got == ("InvalidInputException",
                   "MaxResults must be between 1 and 25 (inclusive) if present"), (
        f"ListUsageProfiles with MaxResults=26 answered {got!r}"
    )

    again = _names_at(glue, 25)
    assert name in again, "after the refused page size, MaxResults=25 no longer lists the profile"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
