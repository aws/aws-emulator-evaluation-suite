"""delete-artifact-arn-length-edge."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-artifact-arn-length-edge'
GROUP = 'validation'
SERVICES = ['sagemaker']

_MAX_LEN = 256


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ArtifactArn one past 256 characters fails the length rule, while an artifact ARN of
    exactly 256 characters clears it and is answered as an artifact that does not exist.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DeleteArtifact.html
    """
    sm = ctx.client("sagemaker")
    head = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:artifact/"
    pad = _MAX_LEN - len(head)
    at_max = head + "0" * pad
    past_max = at_max + "0"
    assert (len(at_max), len(past_max)) == (_MAX_LEN, _MAX_LEN + 1), (len(at_max), len(past_max))

    code, msg = _refusal(lambda: sm.delete_artifact(ArtifactArn=past_max))
    assert code == "ValidationException", f"a {len(past_max)}-character ARN gave {code!r}"
    assert msg.startswith("1 validation error detected: Value '") and msg.endswith(
        "' at 'artifactArn' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_LEN}"
    ), f"the length refusal read {msg!r}"

    code, msg = _refusal(lambda: sm.delete_artifact(ArtifactArn=at_max))
    assert code == "ResourceNotFound", f"a {len(at_max)}-character ARN gave {code!r}: {msg!r}"
    assert msg.startswith("Artifact 'arn:aws") and msg.endswith("' does not exist."), (
        f"the lookup answered {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
