"""assume-root-task-policy-arn-not-a-root-task-policy-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-root-task-policy-arn-not-a-root-task-policy-rejected"
GROUP = "error-semantics"
SERVICES = ["sts"]

# sweep:never — with management credentials this same call shape could mint real root
# credentials in an account where centralized root access is enabled.
@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """AssumeRoot refuses a TaskPolicyArn naming an ordinary managed policy outside the
    root-task job-function set, with a ValidationError ahead of authorization."""

    sts = ctx.client("sts", config=Config(retries={"max_attempts": 1}, parameter_validation=False))

    def _refusal(fn):
        try:
            result = fn()
        except ClientError as exc:
            error = exc.response.get("Error", {})
            return error.get("Code"), error.get("Message")
        raise AssertionError(f"expected a refusal, but the call SUCCEEDED: {result!r}")

    root_task_policy_arn = {"arn": "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy"}

    # Neighbour control: an actual root-task policy ARN is a legal TaskPolicyArn shape and is
    # refused only for lacking authorization to assume root, proving the ValidationError below
    # is specifically about the ordinary managed policy, not about every TaskPolicyArn.
    control_code, _ = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=ctx.account,
            TaskPolicyArn=root_task_policy_arn,
            DurationSeconds=900,
        )
    )
    assert control_code == "AccessDenied", (
        f"expected an actual root-task TaskPolicyArn to pass validation and be refused for "
        f"lacking root-assumption authorization instead, got {control_code}"
    )

    not_a_root_task_policy = {"arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
    code, message = _refusal(
        lambda: sts.assume_root(
            TargetPrincipal=ctx.account,
            TaskPolicyArn=not_a_root_task_policy,
            DurationSeconds=900,
        )
    )
    assert code == "ValidationError", (
        f"expected ValidationError for a TaskPolicyArn outside the root-task set, got {code}"
    )
    assert message == "Request must contain valid AWS managed task policy ARN", message


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
