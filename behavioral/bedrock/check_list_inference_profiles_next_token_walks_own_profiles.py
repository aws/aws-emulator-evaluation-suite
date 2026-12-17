"""list-inference-profiles-next-token-walks-own-profiles."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-inference-profiles-next-token-walks-own-profiles"
GROUP = "pagination"
SERVICES = ["bedrock"]

_SOURCE_MODEL = "amazon.nova-micro-v1:0"
_LIST_MAX = 1000
_LAG_ATTEMPTS = 10


def _whole_listing(bedrock) -> set[str]:
    """Every APPLICATION profile from one maximum-size page, which must be the only page."""
    resp = bedrock.list_inference_profiles(typeEquals="APPLICATION", maxResults=_LIST_MAX)
    assert "nextToken" not in resp, (
        f"a {_LIST_MAX}-item page still carried a nextToken, so it is not the whole listing"
    )
    return {s["inferenceProfileArn"] for s in resp["inferenceProfileSummaries"]}


def _wait_listed(ctx, bedrock, own: list[str]) -> set[str]:
    """The whole listing once it shows every profile in ``own``; raise when it never does."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    delay = 1.0
    for _ in range(_LAG_ATTEMPTS):
        listed = _whole_listing(bedrock)
        if set(own) <= listed:
            return listed
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 2.0)
    missing = len(set(own) - listed)
    raise AssertionError(f"{missing} of the {len(own)} created profiles never appeared in the listing")


def _walk(bedrock, size: int) -> list[tuple[list[str], bool]]:
    """Each page of APPLICATION profiles at ``size`` per page with whether it carried a nextToken."""
    pages: list[tuple[list[str], bool]] = []
    kwargs = {"typeEquals": "APPLICATION", "maxResults": size}
    while True:
        resp = bedrock.list_inference_profiles(**kwargs)
        token = resp.get("nextToken")
        pages.append(([s["inferenceProfileArn"] for s in resp["inferenceProfileSummaries"]], bool(token)))
        if not token:
            return pages
        kwargs["nextToken"] = token


def _source_profile_arn(bedrock) -> str:
    """The Region's own system-defined nova-micro profile, chosen by id so the pick is stable."""
    pages = bedrock.get_paginator("list_inference_profiles").paginate(typeEquals="SYSTEM_DEFINED")
    found = sorted(
        (s["inferenceProfileId"], s["inferenceProfileArn"])
        for page in pages
        for s in page["inferenceProfileSummaries"]
        if s["inferenceProfileId"].endswith("." + _SOURCE_MODEL)
        and not s["inferenceProfileId"].startswith("global.")
    )
    assert found, f"no Regional system-defined inference profile serves {_SOURCE_MODEL!r} here"
    return found[0][1]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListInferenceProfiles returns a nextToken on every page while more profiles remain and none on
    the last, and following it yields full pages, no profile twice, and exactly the whole listing.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListInferenceProfiles.html
    """
    bedrock = ctx.client("bedrock")
    model_arn = _source_profile_arn(bedrock)

    own: list[str] = []
    for i in range(3):
        made = bedrock.create_inference_profile(
            inferenceProfileName=ctx.unique_name(f"sim2real-ip-page{i}-"),
            modelSource={"copyFrom": model_arn},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        arn = made["inferenceProfileArn"]

        def _delete(a=arn) -> None:
            try:
                bedrock.delete_inference_profile(inferenceProfileIdentifier=a)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

        ctx.on_cleanup(_delete)
        own.append(arn)

    # A listing read right after the creates may lag them: wait until it shows all three.
    before = _wait_listed(ctx, bedrock, own)
    # At least three pages whatever the account already holds, in a bounded number of calls.
    size = max(1, len(before) // 3)
    pages = _walk(bedrock, size)
    after = _whole_listing(bedrock)

    flags = [has_token for _, has_token in pages]
    assert flags == [True] * (len(pages) - 1) + [False], (
        f"nextToken presence across {len(pages)} pages was {flags!r}; only the last should lack one"
    )
    short = [i for i, (items, _) in enumerate(pages[:-1]) if len(items) != size]
    assert not short, f"maxResults={size} gave pages {short!r} before the last a different size"
    assert 1 <= len(pages[-1][0]) <= size, (
        f"the last page at maxResults={size} held {len(pages[-1][0])} profile(s)"
    )
    assert len(pages) >= 3, f"{len(before)} profiles at {size} per page fit in {len(pages)} page(s)"

    seen = [a for items, _ in pages for a in items]
    assert len(seen) == len(set(seen)), (
        f"{len(seen) - len(set(seen))} profile(s) appeared on more than one page"
    )
    walked = set(seen)
    assert not set(own) - walked, f"{len(set(own) - walked)} created profile(s) missing from the walk"
    # Bracketed by the whole listing read before and after the walk, so it holds under any change.
    assert before & after <= walked <= before | after, (
        f"the walk held {len(walked - (before | after))} profile(s) neither whole listing held and "
        f"lacked {len((before & after) - walked)} that both held"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
