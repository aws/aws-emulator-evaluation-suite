"""describe-artifact-arn-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-artifact-arn-over-256-chars-rejected"
GROUP = "constraint-edges"
SERVICES = ["sagemaker"]

_ARN_MAX = 256
_VALUE_HEAD = "1 validation error detected: Value '"
_TOO_LONG_TAIL = (
    "' at 'artifactArn' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_ARN_MAX}"
)
_NOT_FOUND_HEAD = "Artifact '"
_NOT_FOUND_TAIL = "' does not exist."


def _padded_arn(ctx, stem: str, total: int) -> str:
    """An artifact ARN in the caller's account and Region, padded to exactly ``total`` characters."""
    head = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:artifact/{stem}-"
    filler = total - len(head)
    assert filler > 0, f"ARN head is already {len(head)} characters, past {total}"
    arn = head + "z" * filler
    assert len(arn) == total, f"built an ARN of {len(arn)} characters, wanted {total}"
    return arn


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeArtifact refuses an ArtifactArn of 257 characters as a validation error, while a
    well-formed ArtifactArn of exactly 256 characters passes validation and is refused only
    because no such artifact exists.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DescribeArtifact.html
    """
    sm = ctx.client("sagemaker")
    stem = ctx.unique_name("sim2real-behav-sm-ghost-")

    too_long = _padded_arn(ctx, stem, _ARN_MAX + 1)
    code, message = _refusal(lambda: sm.describe_artifact(ArtifactArn=too_long))
    assert code == "ValidationException", (
        f"a {_ARN_MAX + 1}-character ArtifactArn gave code {code!r}, expected ValidationException"
    )
    assert message.startswith(_VALUE_HEAD) and message.endswith(_TOO_LONG_TAIL), (
        f"a {_ARN_MAX + 1}-character ArtifactArn gave message {message!r}, "
        f"expected the length-constraint template on 'artifactArn'"
    )

    at_max = _padded_arn(ctx, stem, _ARN_MAX)
    code, message = _refusal(lambda: sm.describe_artifact(ArtifactArn=at_max))
    assert code == "ResourceNotFound", (
        f"a {_ARN_MAX}-character ArtifactArn gave code {code!r}, expected ResourceNotFound"
    )
    assert message.startswith(_NOT_FOUND_HEAD) and message.endswith(_NOT_FOUND_TAIL), (
        f"a {_ARN_MAX}-character ArtifactArn gave message {message!r}, "
        f"expected the artifact-does-not-exist template"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
