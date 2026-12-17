"""list-repositories-unissued-token-rejected-beside-name-ordered-listing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-repositories-unissued-token-rejected-beside-name-ordered-listing"
GROUP = "pagination"
SERVICES = ["codecommit"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_repository(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _own_in_order(cc, own: set, **sort) -> list:
    """Every page of ListRepositories with ``sort``, followed to the end, keeping only ``own``."""
    seen = []
    token = None
    while True:
        page = cc.list_repositories(**sort, **({"nextToken": token} if token else {}))
        seen.extend(r["repositoryName"] for r in page["repositories"] if r["repositoryName"] in own)
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRepositories refuses a continuation token it never issued, and without one lists this
    check's repositories in name order both ways; it grades no walk across more than one page.
    """
    cc = ctx.client("codecommit")
    base = ctx.unique_name("sim2real-cc-lrord-")
    # Suffixes chosen so the name order differs from the creation order.
    names = [f"{base}-m", f"{base}-b", f"{base}-x"]
    for name in names:
        cc.create_repository(repositoryName=name, tags={"sim2real": "list-repositories-order"})
        ctx.on_cleanup(_drop_repository(cc, name))
    own = set(names)

    ascending = _own_in_order(cc, own, sortBy="repositoryName", order="ascending")
    assert ascending == sorted(names), (
        f"ascending by name listed this check's repositories as {ascending!r}"
    )
    descending = _own_in_order(cc, own, sortBy="repositoryName", order="descending")
    assert descending == sorted(names, reverse=True), (
        f"descending by name listed this check's repositories as {descending!r}"
    )

    token = "c2ltMnJlYWwtdW5pc3N1ZWQtdG9rZW4="
    refused = _refusal(lambda: cc.list_repositories(
        sortBy="repositoryName", order="ascending", nextToken=token,
    ))
    assert refused == (
        "InvalidContinuationTokenException",
        f"Error parsing next token: {token}",
    ), f"an unissued continuation token gave {refused!r}"

    again = _own_in_order(cc, own, sortBy="repositoryName", order="ascending")
    assert again == sorted(names), (
        f"after the refused page, the listing returned this check's repositories as {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
