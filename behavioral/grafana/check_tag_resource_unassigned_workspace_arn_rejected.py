"""tag-resource-unassigned-workspace-arn-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-unassigned-workspace-arn-rejected"
GROUP = "tagging"
SERVICES = ["grafana"]


def _failure(fn):
    """Error code and message of ``fn``'s refusal. If ``fn`` succeeds, that is the failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused; AWS answered {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on the well-formed ARN of a workspace that does not exist answers
    NotFoundException, unlike a value that is not an ARN, which is refused as bad syntax;
    ListTagsForResource on the well-formed ARN answers NotFoundException too.
    """
    grafana = ctx.client("grafana")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]
    name = ctx.unique_name("sim2real-tagws-")
    workspace_id = "g-" + hashlib.sha256(name.encode()).hexdigest()[:10]
    arn = f"arn:{partition}:grafana:{ctx.region}:{ctx.account}:/workspaces/{workspace_id}"

    code, message = _failure(
        lambda: grafana.tag_resource(resourceArn=arn, tags={"sim2real": name})
    )
    assert code == "NotFoundException", f"TagResource gave {code!r}: {message!r}"
    expected = "Resource was not found"
    assert message == expected, f"TagResource message {message!r}, expected {expected!r}"

    code, message = _failure(
        lambda: grafana.tag_resource(resourceArn=name, tags={"sim2real": name})
    )
    assert code == "BadRequestException", (
        f"TagResource on a value that is not an ARN gave {code!r}: {message!r}"
    )
    syntax = "Invalid input resource arn: bad syntax"
    assert message == syntax, f"non-ARN message {message!r}, expected {syntax!r}"

    code, message = _failure(lambda: grafana.list_tags_for_resource(resourceArn=arn))
    assert code == "NotFoundException", (
        f"ListTagsForResource after the refused tag gave {code!r}: {message!r}"
    )
    assert message == expected, f"ListTagsForResource message {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
