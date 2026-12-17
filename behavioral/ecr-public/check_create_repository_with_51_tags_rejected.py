"""create-repository-with-51-tags-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-51-tags-rejected"
GROUP = "repository-tags"
SERVICES = ["ecr-public"]

TAG_LIMIT = 50


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _remove(ecr, name):
    """Delete repository ``name``; a repository that is already gone is fine."""
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _tag_set(count, owner):
    """``count`` distinct tags, the first one marking the repository's owner."""
    pairs = [{"Key": "sim2real", "Value": owner}]
    pairs += [{"Key": f"slot-{i:02d}", "Value": f"v{i}"} for i in range(1, count)]
    return pairs


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository with 51 tags is refused TooManyTagsException and creates nothing, while
    the same request with 50 tags creates a repository that lists exactly those 50 tags.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/public/ecr-public-using-tags.html
    """
    ecr = ctx.client("ecr-public")
    over = ctx.unique_name("sim2real-tagcap-over-")
    at = ctx.unique_name("sim2real-tagcap-at-")
    # A refused create leaves nothing; this removes a repository a target wrongly creates.
    ctx.on_cleanup(lambda: _remove(ecr, over))

    too_many = _tag_set(TAG_LIMIT + 1, CHECK)
    got = _refused(lambda: ecr.create_repository(repositoryName=over, tags=too_many))
    assert got == ("TooManyTagsException", "The number of tags exceeds the limit"), (
        f"a create carrying {len(too_many)} tags was answered {got!r}"
    )
    missing = (
        "RepositoryNotFoundException",
        f"The repository with name '{over}' does not exist in the registry with id '{ctx.account}'",
    )
    read = _refused(lambda: ecr.describe_repositories(repositoryNames=[over]))
    assert read == missing, f"after the refused create, DescribeRepositories gave {read!r}"

    at_limit = _tag_set(TAG_LIMIT, CHECK)
    made = ecr.create_repository(repositoryName=at, tags=at_limit)["repository"]
    ctx.on_cleanup(lambda: _remove(ecr, at))
    assert made["repositoryName"] == at, f"the {TAG_LIMIT}-tag create made {made['repositoryName']!r}"

    listed = ecr.list_tags_for_resource(resourceArn=made["repositoryArn"])["tags"]
    want = {t["Key"]: t["Value"] for t in at_limit}
    have = {t["Key"]: t["Value"] for t in listed}
    assert len(listed) == TAG_LIMIT and have == want, (
        f"the repository lists {len(listed)} tags; missing {sorted(set(want) - set(have))!r}, "
        f"unexpected {sorted(set(have) - set(want))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
