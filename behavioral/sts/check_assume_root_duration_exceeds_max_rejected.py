"""assume-root-duration-exceeds-max-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-root-duration-exceeds-max-rejected"
GROUP = "error-semantics"
SERVICES = ["sts"]

# sweep:never — AssumeRoot only ever runs against an account's own organization root grant, so
# the probe below is a pure validation negative scoped to this one account's own identity.
@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """AssumeRoot refuses a DurationSeconds one second past the 900s maximum with a
    ValidationError, ahead of authorizing the caller to assume root in the target account."""

    sts = ctx.client("sts", config=Config(retries={"max_attempts": 1}, parameter_validation=False))

    def _refusal(fn):
        try:
            result = fn()
        except ClientError as exc:
            error = exc.response.get("Error", {})
            return error.get("Code"), error.get("Message")
        raise AssertionError(f"expected a refusal, but the call SUCCEEDED: {result!r}")

    target_principal = ctx.account
    task_policy_arn = {"arn": "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy"}

    # Neighbour control: the same request with DurationSeconds at the maximum passes range
    # validation and is refused only for lacking authorization to assume root, proving the
    # ValidationError below is specifically about the one extra second.
    control_code, _ = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=target_principal,
            TaskPolicyArn=task_policy_arn,
            DurationSeconds=900,
        )
    )
    assert control_code == "AccessDenied", (
        f"expected a max-duration request to pass range validation and be refused for lacking "
        f"root-assumption authorization instead, got {control_code}"
    )

    code, message = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=target_principal,
            TaskPolicyArn=task_policy_arn,
            DurationSeconds=901,
        )
    )
    assert code == "ValidationError", (
        f"expected ValidationError for DurationSeconds one second past the max, got {code}"
    )
    assert message == (
        "1 validation error detected: Value '901' at 'durationSeconds' failed to satisfy "
        "constraint: Member must have value less than or equal to 900"
    ), message


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
