"""resiliency-policy-create-members-read-back-by-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resiliency-policy-create-members-read-back-by-describe"
GROUP = "resiliency-policy"
SERVICES = ["resiliencehub"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deadline(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (wanted if left is None else max(5.0, min(wanted, left - 30)))


def _members(policy: dict) -> dict:
    keys = ("policyName", "policyDescription", "dataLocationConstraint", "tier", "policy", "tags")
    return {k: policy.get(k) for k in keys}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member CreateResiliencyPolicy sets (name, description, data location, tier, the
    per-disruption targets and tags) reads back unchanged through Describe, List and the tag read.
    """
    rh = ctx.client("resiliencehub")

    name = ctx.unique_name("sim2real-rhpol-")
    targets = {
        "Software": {"rtoInSecs": 900, "rpoInSecs": 120},
        "Hardware": {"rtoInSecs": 2700, "rpoInSecs": 240},
        "AZ": {"rtoInSecs": 3600, "rpoInSecs": 480},
        "Region": {"rtoInSecs": 14400, "rpoInSecs": 960},
    }
    sent = {
        "policyName": name,
        "policyDescription": "Targets for the order intake tier",
        "dataLocationConstraint": "SameContinent",
        "tier": "Important",
        "policy": targets,
        "tags": {"sim2real": CHECK, "cost-centre": "intake-42"},
    }
    created = rh.create_resiliency_policy(clientToken=ctx.unique_name("tok-"), **sent)["policy"]
    arn = created["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: rh.delete_resiliency_policy(policyArn=a), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[a-z-]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:"
        r"resiliency-policy/[0-9a-f-]{36}",
        arn,
    ), f"CreateResiliencyPolicy returned a policyArn of unexpected shape: {arn!r}"
    assert _members(created) == sent, (
        f"the create response carried {_members(created)!r}, expected the members sent {sent!r}"
    )

    stop = _deadline(ctx, 60.0)
    while True:
        try:
            described = rh.describe_resiliency_policy(policyArn=arn)["policy"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or (
                time.monotonic() >= stop
            ):
                raise
            time.sleep(2)
    assert described["policyArn"] == arn, (
        f"Describe returned policyArn {described['policyArn']!r} for the policy it was asked for"
    )
    assert _members(described) == sent, (
        f"DescribeResiliencyPolicy read {_members(described)!r}, expected {sent!r}"
    )

    listed: list = []
    token = None
    while True:
        page = rh.list_resiliency_policies(
            policyName=name, **({"nextToken": token} if token else {})
        )
        listed.extend(page["resiliencyPolicies"])
        token = page.get("nextToken")
        if not token:
            break
    assert [p["policyArn"] for p in listed] == [arn], (
        f"listing by name {name!r} returned {len(listed)} policies, expected exactly the one created"
    )
    # The list summary's tags member does not carry the policy's tags; the tag read grades them.
    summary = {k: v for k, v in _members(listed[0]).items() if k != "tags"}
    untagged = {k: v for k, v in sent.items() if k != "tags"}
    assert summary == untagged, (
        f"ListResiliencyPolicies read {summary!r}, expected {untagged!r}"
    )

    tag_read = rh.list_tags_for_resource(resourceArn=arn)["tags"]
    assert tag_read == sent["tags"], (
        f"ListTagsForResource read {tag_read!r}, expected the create's tags {sent['tags']!r}"
    )

    rh.delete_resiliency_policy(policyArn=arn)
    stop = _deadline(ctx, 60.0)
    while True:
        try:
            rh.describe_resiliency_policy(policyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        assert time.monotonic() < stop, "the deleted policy still described after the wait"
        time.sleep(2)
    gone = _refusal(lambda: rh.describe_resiliency_policy(policyArn=arn))
    want = ("ResourceNotFoundException", f"ResiliencyPolicy {arn} not found")
    assert gone == want, f"reading the deleted policy gave {gone!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
