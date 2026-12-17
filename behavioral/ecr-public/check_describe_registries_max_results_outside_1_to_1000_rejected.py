"""describe-registries-max-results-outside-1-to-1000-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-registries-max-results-outside-1-to-1000-rejected"
GROUP = "registry-listing"
SERVICES = ["ecr-public"]


def _refused(fn):
    """(code, message) that ``fn`` is refused with; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _registry_ids(ecr, page_size):
    """Every registry id DescribeRegistries lists, read page by page at ``page_size``; every page
    but the last holds exactly ``page_size`` registries and the last holds one to ``page_size``."""
    ids, token = [], None
    for _ in range(20):
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = ecr.describe_registries(**kwargs)
        held = len(page["registries"])
        token = page.get("nextToken")
        if token:
            assert held == page_size, f"a page of size {page_size} with a nextToken held {held}"
        else:
            assert 1 <= held <= page_size, f"the last page of size {page_size} held {held}"
        ids.extend(r["registryId"] for r in page["registries"])
        if not token:
            return ids
    raise AssertionError("DescribeRegistries kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeRegistries refuses a maxResults of 0 and of 1001, while pages of 1 and of 1000 walk
    the same registry list, each full page holding exactly its size, the caller's own among them.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_DescribeRegistries.html
    """
    ecr = ctx.client("ecr-public")
    raw = ctx.client("ecr-public", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-regpage-")
    # The registry and its default alias exist once it holds a repository.
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_repository(ecr, name))

    smallest = _registry_ids(ecr, 1)
    assert ctx.account in smallest, f"pages of one registry listed {smallest!r}"
    assert len(set(smallest)) == len(smallest), f"pages of one registry repeated one: {smallest!r}"
    largest = _registry_ids(ecr, 1000)
    assert largest == smallest, (
        f"pages of 1000 registries listed {largest!r}, pages of one listed {smallest!r}"
    )

    zero = _refused(lambda: raw.describe_registries(maxResults=0))
    assert zero == (
        "InvalidParameterException",
        "Invalid parameter at 'maxResults' failed to satisfy constraint: 'Member must have value "
        "greater than or equal to 1'",
    ), (
        f"maxResults 0 answered {zero!r}"
    )
    over = _refused(lambda: raw.describe_registries(maxResults=1001))
    assert over == (
        "InvalidParameterException",
        "Invalid parameter at 'maxResults' failed to satisfy constraint: 'Member must have value "
        "less than or equal to 1000'",
    ), (
        f"maxResults 1001 answered {over!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
