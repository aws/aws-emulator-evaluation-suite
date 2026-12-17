"""list-group-policies-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-group-policies-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["iam"]

_ACTIONS = ("sns:ListTopics", "sqs:ListQueues", "s3:ListAllMyBuckets", "kms:ListKeys", "logs:DescribeLogGroups")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _unpaged(iam, group: str, want: set, *, budget_s: float = 60.0) -> list:
    """The one-call listing, once it holds every inline policy the check wrote."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = iam.list_group_policies(GroupName=group)
        names = resp["PolicyNames"]
        if set(names) == want:
            assert resp.get("IsTruncated") is False, (
                f"an unpaged listing of {len(names)} names reports IsTruncated "
                f"{resp.get('IsTruncated')!r}"
            )
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the listing held {sorted(names)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGroupPolicies walked two names at a time by Marker returns pages that together equal
    the unpaged listing, in its order, with no name twice and every page but the last truncated.
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-gpchain-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))

    written = set()
    for i, action in enumerate(_ACTIONS):
        name = f"inline-{i}-{action.split(':')[0]}"
        iam.put_group_policy(
            GroupName=group, PolicyName=name,
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
            }),
        )
        ctx.on_cleanup(_teardown(
            lambda g=group, n=name: iam.delete_group_policy(GroupName=g, PolicyName=n),
            "NoSuchEntity",
        ))
        written.add(name)

    whole = _unpaged(iam, group, written)

    pages: list[list[str]] = []
    marker = None
    for _ in range(len(_ACTIONS) + 1):
        kw = {"Marker": marker} if marker else {}
        resp = iam.list_group_policies(GroupName=group, MaxItems=2, **kw)
        page = resp["PolicyNames"]
        assert len(page) <= 2, f"a MaxItems=2 page held {len(page)} names: {page!r}"
        pages.append(page)
        if not resp.get("IsTruncated"):
            assert "Marker" not in resp, f"the last page still carries a Marker: {resp['Marker']!r}"
            break
        marker = resp.get("Marker")
        assert marker, f"page {len(pages)} is truncated but carries no Marker: {resp!r}"
    else:
        raise AssertionError(f"the Marker chain did not end within {len(_ACTIONS) + 1} pages: {pages!r}")

    joined = [n for page in pages for n in page]
    assert len(joined) == len(set(joined)), f"a name appears on two pages: {pages!r}"
    assert joined == whole, f"pages {pages!r} do not concatenate to the unpaged list {whole!r}"
    assert len(pages) >= 3, f"five names at two per page arrived in {len(pages)} page(s): {pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
