"""lifecycle-policy-with-an-any-rule-ahead-of-a-tagged-rule-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-policy-with-an-any-rule-ahead-of-a-tagged-rule-rejected"
GROUP = "lifecycle"
SERVICES = ["ecr"]

_EXPECTED_MESSAGE = (
    "Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint: 'Lifecycle policy "
    "validation failure: Rule for tagStatus=ANY must have the lowest priority per storage class.'"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the policy was accepted: {out!r}")


def _policy(any_priority: int, tagged_priority: int) -> str:
    return json.dumps({"rules": [
        {"rulePriority": tagged_priority, "description": "trim old nightly builds",
         "selection": {"tagStatus": "tagged", "tagPrefixList": ["nightly"],
                       "countType": "imageCountMoreThan", "countNumber": 3},
         "action": {"type": "expire"}},
        {"rulePriority": any_priority, "description": "cap every image",
         "selection": {"tagStatus": "any", "countType": "imageCountMoreThan",
                       "countNumber": 20},
         "action": {"type": "expire"}},
    ]})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule with tagStatus any must carry the highest rulePriority: placed ahead of a tagged
    rule the policy is refused and the stored policy is unchanged; placed last it is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-behav-lcany-")
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))

    accepted = _policy(any_priority=9, tagged_priority=4)
    put = ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=accepted)
    assert put["repositoryName"] == repo, f"PutLifecyclePolicy named {put['repositoryName']!r}"
    stored = json.loads(ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"])
    assert [r["rulePriority"] for r in stored["rules"]] == [4, 9], (
        f"the accepted policy was stored with priorities {stored['rules']!r}"
    )

    got = _refused(lambda: ecr.put_lifecycle_policy(
        repositoryName=repo, lifecyclePolicyText=_policy(any_priority=2, tagged_priority=4)
    ))
    assert got == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"an any rule ahead of a tagged rule gave {got!r}"
    )

    after = json.loads(ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"])
    assert after == stored, f"the refused put changed the stored policy to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
