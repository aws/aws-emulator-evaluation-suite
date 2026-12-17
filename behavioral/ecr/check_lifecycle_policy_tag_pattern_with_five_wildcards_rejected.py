"""lifecycle-policy-tag-pattern-with-five-wildcards-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-policy-tag-pattern-with-five-wildcards-rejected"
GROUP = "lifecycle-policy"
SERVICES = ["ecr"]


def _policy(pattern: str) -> dict:
    """A one-rule policy expiring tagged images that match ``pattern`` beyond three."""
    return {
        "rules": [
            {
                "rulePriority": 1,
                "description": "keep three matching release images",
                "selection": {
                    "tagStatus": "tagged",
                    "tagPatternList": [pattern],
                    "countType": "imageCountMoreThan",
                    "countNumber": 3,
                },
                "action": {"type": "expire"},
            }
        ]
    }


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy_until(ecr, repo: str, want: dict, budget_s: float = 30.0) -> dict:
    """Poll GetLifecyclePolicy until its document equals ``want``; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        have = json.loads(ecr.get_lifecycle_policy(repositoryName=repo)["lifecyclePolicyText"])
        if have == want or time.monotonic() > deadline:
            return have
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A tagPatternList string may hold at most four wildcards: four are stored and echoed back,
    five are refused with InvalidParameterException and the stored policy stays as it was.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-lcwild-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    four = _policy("rel*a*b*c*")
    four_text = json.dumps(four)
    put = ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=four_text)
    assert put["registryId"] == ctx.account, (
        f"PutLifecyclePolicy answered registryId {put.get('registryId')!r}, not the caller's account"
    )
    assert put["repositoryName"] == repo, (
        f"PutLifecyclePolicy answered repositoryName {put.get('repositoryName')!r}, expected {repo!r}"
    )
    assert json.loads(put["lifecyclePolicyText"]) == four, (
        f"PutLifecyclePolicy echoed {put['lifecyclePolicyText']!r}, not the four-wildcard policy"
    )

    stored = _policy_until(ecr, repo, four)
    assert stored == four, f"GetLifecyclePolicy returned {stored!r} after the accepted put"

    five_text = json.dumps(_policy("rel*a*b*c*d*"))
    code, message = _refusal(
        lambda: ecr.put_lifecycle_policy(repositoryName=repo, lifecyclePolicyText=five_text)
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint: 'Lifecycle policy "
        "validation failure: Invalid tag pattern provided. Total number of * must not exceed 4'",
    ), (
        f"a five-wildcard tag pattern gave {(code, message)!r}"
    )

    after = _policy_until(ecr, repo, four)
    assert after == four, f"the refused put changed the stored policy to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
