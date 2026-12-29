"""tag-resource-unknown-workspace-arn-stores-no-tags-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-unknown-workspace-arn-stores-no-tags-rejected"
GROUP = "error-semantics"
SERVICES = ["grafana"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on the workspace ARN of a never-issued id is refused with NotFoundException, a
    ListTagsForResource of that ARN answers NotFoundException before and after it, UntagResource is
    refused alike, and an ARN of a non-workspace resource type is refused with BadRequestException.
    """
    grafana = ctx.client("grafana")
    unknown = "g-" + hashlib.sha256(ctx.unique_name("sim2real-gfn-tag-").encode()).hexdigest()[:10]
    arn = f"arn:aws:grafana:{ctx.region}:{ctx.account}:/workspaces/{unknown}"

    missing = ("NotFoundException", "Resource was not found")

    before = _refusal(lambda: grafana.list_tags_for_resource(resourceArn=arn))
    assert before == missing, f"listing tags of an unknown workspace ARN answered {before!r}, expected {missing!r}"

    tagged = _refusal(lambda: grafana.tag_resource(resourceArn=arn, tags={"sim2real": CHECK}))
    assert tagged == missing, f"tagging an unknown workspace ARN answered {tagged!r}, expected {missing!r}"

    after = _refusal(lambda: grafana.list_tags_for_resource(resourceArn=arn))
    assert after == missing, f"after the refused tag, listing answered {after!r}, expected {missing!r}"

    untagged = _refusal(lambda: grafana.untag_resource(resourceArn=arn, tagKeys=["sim2real"]))
    assert untagged == missing, f"untagging an unknown workspace ARN answered {untagged!r}, expected {missing!r}"

    # The neighbour: an ARN naming a resource type grafana does not tag is refused as malformed,
    # so the not-found above is about the workspace, not the ARN's form.
    other_type = f"arn:aws:grafana:{ctx.region}:{ctx.account}:/dashboards/{unknown}"
    malformed = _refusal(lambda: grafana.list_tags_for_resource(resourceArn=other_type))
    expected_malformed = ("BadRequestException", "Invalid input resource arn")
    assert malformed == expected_malformed, (
        f"an ARN of a non-workspace resource type answered {malformed!r}, expected {expected_malformed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
