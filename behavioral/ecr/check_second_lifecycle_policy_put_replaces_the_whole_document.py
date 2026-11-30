"""second-lifecycle-policy-put-replaces-the-whole-document."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-lifecycle-policy-put-replaces-the-whole-document"
GROUP = "lifecycle-policy"
SERVICES = ["ecr"]

_TAGS = [{"Key": "sim2real", "Value": "ecracc"}, {"Key": "sim2real:managed", "Value": "true"}]

_KEEP_TEN = {"rules": [{"rulePriority": 1, "description": "Keep only the last 10 images",
                        "selection": {"tagStatus": "any", "countType": "imageCountMoreThan",
                                      "countNumber": 10},
                        "action": {"type": "expire"}}]}
_TWO_RULES = {"rules": [
    {"rulePriority": 1, "description": "Keep the last 3 release images",
     "selection": {"tagStatus": "tagged", "tagPrefixList": ["rel"],
                   "countType": "imageCountMoreThan", "countNumber": 3},
     "action": {"type": "expire"}},
    {"rulePriority": 2, "description": "Expire untagged images after 14 days",
     "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed",
                   "countUnit": "days", "countNumber": 14},
     "action": {"type": "expire"}}]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second PutLifecyclePolicy replaces the stored document whole, never merging rules by
    priority, so the keep-ten rule is gone; deleting then returns and removes only the replacement.
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecracc-repo-")
    ecr.create_repository(repositoryName=name, tags=list(_TAGS))
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))

    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(_KEEP_TEN))
    first = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert first == _KEEP_TEN, f"the first put stored {first!r}, put {_KEEP_TEN!r}"

    put = ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps(_TWO_RULES))
    assert json.loads(put["lifecyclePolicyText"]) == _TWO_RULES, (
        f"the second PutLifecyclePolicy echoed {put['lifecyclePolicyText']!r}")
    stored = json.loads(ecr.get_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert stored == _TWO_RULES, (
        f"GetLifecyclePolicy must return exactly the second document; got {stored!r}")
    priority_one = [r for r in stored["rules"] if r["rulePriority"] == 1]
    assert [r["selection"]["tagStatus"] for r in priority_one] == ["tagged"], (
        f"rule priority 1 must be the replacement's tagged rule, not the keep-ten rule: "
        f"{priority_one!r}")

    removed = json.loads(ecr.delete_lifecycle_policy(repositoryName=name)["lifecyclePolicyText"])
    assert removed == _TWO_RULES, f"DeleteLifecyclePolicy returned {removed!r}, expected the replacement"
    after = _error(lambda: ecr.get_lifecycle_policy(repositoryName=name))
    assert after == ("LifecyclePolicyNotFoundException",
                     f"Lifecycle policy does not exist for the repository with name '{name}' in the "
                     f"registry with id '{ctx.account}'"), (
        f"after one delete no earlier document may resurface; GetLifecyclePolicy answered {after!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; it must be refused")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
