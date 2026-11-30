"""assume-root-malformed-target-principal-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-root-malformed-target-principal-rejected"
GROUP = "error-semantics"
SERVICES = ["sts"]

# sweep:never — with management credentials this same call shape could mint real root
# credentials in an account where centralized root access is enabled.
@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """AssumeRoot refuses a TargetPrincipal that is not a 12-digit account id, within the
    length bound the type otherwise allows, with a ValidationError ahead of authorization."""

    sts = ctx.client("sts", config=Config(retries={"max_attempts": 1}, parameter_validation=False))

    def _refusal(fn):
        try:
            result = fn()
        except ClientError as exc:
            error = exc.response.get("Error", {})
            return error.get("Code"), error.get("Message")
        raise AssertionError(f"expected a refusal, but the call SUCCEEDED: {result!r}")

    task_policy_arn = {"arn": "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy"}

    # Neighbour control: this account's own id is a legal TargetPrincipal shape and is refused
    # only for lacking authorization to assume root, proving the ValidationError below is
    # specifically about the malformed value, not about every TargetPrincipal.
    control_code, _ = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=ctx.account, TaskPolicyArn=task_policy_arn, DurationSeconds=900
        )
    )
    assert control_code == "AccessDenied", (
        f"expected a well-formed TargetPrincipal to pass validation and be refused for lacking "
        f"root-assumption authorization instead, got {control_code}"
    )

    malformed_target = "not-an-account-id-but-long-enough"
    code, message = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=malformed_target, TaskPolicyArn=task_policy_arn, DurationSeconds=900
        )
    )
    assert code == "ValidationError", (
        f"expected ValidationError for a TargetPrincipal that is not an account id, got {code}"
    )
    assert message == "Request must contain a valid target principal", message


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
