"""list-activity-types-page-bounds-and-invalid-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-activity-types-page-bounds-and-invalid-token-rejected"
GROUP = "listing"
SERVICES = ["swf"]

_OVERSIZED_PAGE = (
    "ValidationException",
    "1 validation error detected: Value '1001' at 'maximumPageSize' failed to satisfy "
    "constraint: Member must have value less than or equal to 1000",
)
_INVALID_TOKEN = ("ValidationException", "Invalid token")
_VERSIONS = ("1.0", "2.0")


def expect_error(fn, code, message):
    """Call fn(); it must raise a ClientError with exactly this code and message."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message"))
        assert got == (code, message), f"refusal: want {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"refusal: want {(code, message)!r}, but the call returned {result!r}")


def _retire_activity(swf, domain: str, ref: dict) -> None:
    """Deprecate, then delete, one activity type version; only its own absence is tolerated."""
    for step, tolerated in (
        (swf.deprecate_activity_type, ("TypeDeprecatedFault", "UnknownResourceFault")),
        (swf.delete_activity_type, ("UnknownResourceFault",)),
    ):
        try:
            step(domain=domain, activityType=ref)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in tolerated:
                raise


def _versions_of(page: dict) -> list:
    return [info["activityType"]["version"] for info in page["typeInfos"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListActivityTypes takes maximumPageSize 1000 and refuses 1001; an invented nextPageToken
    is refused 'Invalid token' while the token from a one-item page yields the second version.
    """
    swf = ctx.client("swf")
    domain = _shared_domain(ctx)
    activity = ctx.unique_name("sim2real-behav-pagetokenact-")
    queue = ctx.unique_name("sim2real-behav-pagetokenact-tl-")
    for version in _VERSIONS:
        swf.register_activity_type(
            domain=domain,
            name=activity,
            version=version,
            defaultTaskList={"name": queue},
            defaultTaskScheduleToStartTimeout="120",
            defaultTaskStartToCloseTimeout="120",
            defaultTaskScheduleToCloseTimeout="NONE",
            defaultTaskHeartbeatTimeout="NONE",
        )
        ctx.on_cleanup(
            lambda ref={"name": activity, "version": version}: _retire_activity(swf, domain, ref)
        )

    def listing(**extra):
        return swf.list_activity_types(
            domain=domain, name=activity, registrationStatus="REGISTERED", **extra
        )

    # Upper bound of the page size: 1000 is accepted, one more is refused.
    at_limit = sorted(_versions_of(listing(maximumPageSize=1000)))
    assert at_limit == list(_VERSIONS), (
        f"maximumPageSize=1000: want versions {list(_VERSIONS)!r}, got {at_limit!r}"
    )
    expect_error(lambda: listing(maximumPageSize=1001), *_OVERSIZED_PAGE)

    # One item per page: the first page holds 1.0 and hands back a token.
    page_one = listing(maximumPageSize=1)
    assert _versions_of(page_one) == ["1.0"], (
        f"page 1 at size 1: want ['1.0'], got {_versions_of(page_one)!r}"
    )
    issued = page_one.get("nextPageToken")
    assert issued, f"page 1 of 2 at size 1: want a nextPageToken, got {issued!r}"

    expect_error(lambda: listing(nextPageToken="not-a-real-token"), *_INVALID_TOKEN)

    # The token SWF issued still resumes after the refused one: page 2 is the last.
    page_two = listing(maximumPageSize=1, nextPageToken=issued)
    assert _versions_of(page_two) == ["2.0"], (
        f"page 2 via the issued token: want ['2.0'], got {_versions_of(page_two)!r}"
    )
    assert not page_two.get("nextPageToken"), (
        f"page 2 of 2: want no nextPageToken, got {page_two.get('nextPageToken')!r}"
    )


_SHARED_DOMAIN = "sim2real-swf-shared"


def _shared_domain(ctx) -> str:
    """The account's shared SWF domain, registered if absent and never deprecated: SWF has no
    DeleteDomain, and a deprecated domain counts toward the registered-domain quota."""
    swf = ctx.client("swf")
    try:
        status = swf.describe_domain(name=_SHARED_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_SHARED_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_SHARED_DOMAIN)
    except ClientError as exc:
        # A concurrent run registered or restored it first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _SHARED_DOMAIN


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
