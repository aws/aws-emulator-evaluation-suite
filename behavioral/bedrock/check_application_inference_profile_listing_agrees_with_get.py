"""application-inference-profile-listing-agrees-with-get."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-inference-profile-listing-agrees-with-get"
GROUP = "relation"
SERVICES = ["bedrock"]

_SOURCE_SUFFIX = ".amazon.nova-micro-v1:0"
_SHARED_FIELDS = (
    "createdAt",
    "description",
    "inferenceProfileArn",
    "inferenceProfileId",
    "inferenceProfileName",
    "models",
    "status",
    "type",
    "updatedAt",
)


def _gone_ok(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the named not-found codes count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return runner


def _summaries(bedrock, kind: str) -> list:
    items: list = []
    kwargs = {"typeEquals": kind, "maxResults": 100}
    for _ in range(50):
        page = bedrock.list_inference_profiles(**kwargs)
        items.extend(page["inferenceProfileSummaries"])
        token = page.get("nextToken")
        if not token:
            return items
        kwargs["nextToken"] = token
    raise AssertionError("ListInferenceProfiles kept returning nextToken after 50 pages")


def _listed_item(bedrock, arn: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        hits = [s for s in _summaries(bedrock, "APPLICATION") if s["inferenceProfileArn"] == arn]
        if hits:
            assert len(hits) == 1, f"the profile was listed {len(hits)} times, expected once"
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the created profile never appeared in the listing in {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For an application inference profile, the ListInferenceProfiles summary and the
    GetInferenceProfile answer carry identical values for every field the two share.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-aip-rel-")
    description = "copy of nova micro for listing agreement"
    # The model has no in-Region on-demand throughput, so the copy is of its geographic profile.
    sources = [
        s
        for s in _summaries(bedrock, "SYSTEM_DEFINED")
        if s["inferenceProfileId"].endswith(_SOURCE_SUFFIX)
    ]
    assert sources, f"no system-defined inference profile ends in {_SOURCE_SUFFIX!r}"
    source_arn = sources[0]["inferenceProfileArn"]
    source = bedrock.get_inference_profile(inferenceProfileIdentifier=source_arn)
    source_models = sorted(m["modelArn"] for m in source["models"])

    created = bedrock.create_inference_profile(
        inferenceProfileName=name,
        description=description,
        modelSource={"copyFrom": source["inferenceProfileArn"]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = created["inferenceProfileArn"]
    ctx.on_cleanup(
        _gone_ok(
            lambda a=arn: bedrock.delete_inference_profile(inferenceProfileIdentifier=a),
            "ResourceNotFoundException",
        )
    )
    arn_match = re.fullmatch(
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}"
        r":application-inference-profile/([a-z0-9]{12})",
        arn,
    )
    assert arn_match, (
        f"CreateInferenceProfile returned a {len(arn)}-char ARN not shaped as an "
        "application inference profile's"
    )

    got = bedrock.get_inference_profile(inferenceProfileIdentifier=arn)
    assert got["inferenceProfileName"] == name, f"Get returned name {got['inferenceProfileName']!r}"
    assert got["description"] == description, f"Get returned description {got.get('description')!r}"
    assert got["type"] == "APPLICATION", f"Get returned type {got['type']!r}, expected APPLICATION"
    assert got["status"] == "ACTIVE", f"Get returned status {got['status']!r}, expected ACTIVE"
    assert sorted(m["modelArn"] for m in got["models"]) == source_models, (
        f"Get returned models {got['models']!r}, expected the source profile's {source_models!r}"
    )
    assert got["inferenceProfileId"] == arn_match.group(1), (
        f"Get returned a {len(got['inferenceProfileId'])}-char id, not the ARN's last segment"
    )

    item = _listed_item(bedrock, arn)
    missing = [f for f in _SHARED_FIELDS if f not in item or f not in got]
    assert not missing, f"fields absent from the summary or the Get answer: {missing!r}"
    differing = {f: (item[f], got[f]) for f in _SHARED_FIELDS if item[f] != got[f]}
    assert not differing, f"summary and Get disagree as (listed, got): {differing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
