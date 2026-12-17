"""list-inference-profiles-forged-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-inference-profiles-forged-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock"]

_SOURCE_MODEL = "amazon.nova-micro-v1:0"
_FORGED = "c2ltMnJlYWwtbm90LWEtcGFnZS10b2tlbg"
_LIST_MAX = 1000
_LAG_ATTEMPTS = 10


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` was refused with; raise when it was accepted instead."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a forged nextToken was accepted: {resp.get('inferenceProfileSummaries')!r}")


def _arns(resp) -> list[str]:
    """The profile ARNs one listing page holds, in page order."""
    return [s["inferenceProfileArn"] for s in resp["inferenceProfileSummaries"]]


def _await_own_listed(ctx, bedrock, own: list[str]) -> None:
    """Return once one maximum-size listing shows every profile in ``own``; raise when it never does."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    delay = 1.0
    for _ in range(_LAG_ATTEMPTS):
        listed = set(_arns(bedrock.list_inference_profiles(typeEquals="APPLICATION", maxResults=_LIST_MAX)))
        if set(own) <= listed:
            return
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 2.0)
    raise AssertionError(f"{len(set(own) - listed)} of the {len(own)} created profiles never listed")


def _rest(bedrock, token: str) -> list[str]:
    """Every profile after ``token``, following each further nextToken to the end."""
    found: list[str] = []
    while token:
        resp = bedrock.list_inference_profiles(
            typeEquals="APPLICATION", maxResults=_LIST_MAX, nextToken=token
        )
        found += _arns(resp)
        token = resp.get("nextToken")
    return found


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListInferenceProfiles refuses a nextToken it never issued, while the token it returned for a
    one-item page is accepted and continues the listing through the caller's own profiles.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListInferenceProfiles.html
    """
    bedrock = ctx.client("bedrock")
    model_arn = _source_profile_arn(bedrock)

    arns = []
    for i in range(2):
        arn = bedrock.create_inference_profile(
            inferenceProfileName=ctx.unique_name(f"sim2real-ip-tok{i}-"),
            modelSource={"copyFrom": model_arn},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["inferenceProfileArn"]

        def _delete(a=arn) -> None:
            try:
                bedrock.delete_inference_profile(inferenceProfileIdentifier=a)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

        ctx.on_cleanup(_delete)
        arns.append(arn)

    # A listing read right after the creates may lag them: wait until both are listed.
    _await_own_listed(ctx, bedrock, arns)

    first = bedrock.list_inference_profiles(typeEquals="APPLICATION", maxResults=1)
    token = first.get("nextToken")
    assert token, f"a one-item page of at least two profiles carried no nextToken: {first!r}"
    second = bedrock.list_inference_profiles(
        typeEquals="APPLICATION", maxResults=1, nextToken=token
    )
    page_one, page_two = _arns(first), _arns(second)
    assert len(page_one) == 1 and len(page_two) == 1 and page_one != page_two, (
        f"pages one and two held {len(page_one)} and {len(page_two)} item(s), "
        f"the same profile: {page_one == page_two}"
    )
    walked = page_one + page_two + _rest(bedrock, second.get("nextToken", ""))
    assert len(walked) == len(set(walked)), (
        f"{len(walked) - len(set(walked))} profile(s) recurred after the issued token"
    )
    missing = set(arns) - set(walked)
    assert not missing, f"{len(missing)} created profile(s) never reached by following the issued token"

    got = _refusal(
        lambda: bedrock.list_inference_profiles(
            typeEquals="APPLICATION", maxResults=1, nextToken=_FORGED
        )
    )
    want = ("ValidationException", "The provided next token is invalid")
    assert got == want, f"a forged nextToken gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
