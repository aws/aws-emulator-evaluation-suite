"""user-pool-client-list-items-agree-with-describe."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'user-pool-client-list-items-agree-with-describe'
GROUP = 'app-clients'
SERVICES = ['cognito-idp']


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _all_clients(idp, pool_id) -> list:
    items, token = [], None
    for _ in range(10):
        kwargs = {"NextToken": token} if token else {}
        page = idp.list_user_pool_clients(UserPoolId=pool_id, MaxResults=2, **kwargs)
        items.extend(page["UserPoolClients"])
        token = page.get("NextToken")
        if not token:
            return items
    raise AssertionError("ListUserPoolClients still returned a NextToken after 10 pages")


def _listed_ids(idp, pool_id, expected: list) -> list:
    """The listed client ids, polled until they equal ``expected`` (a list may trail a write)."""
    ids = []
    for _ in range(10):
        ids = sorted(c.get("ClientId") for c in _all_clients(idp, pool_id))
        if ids == expected:
            break
        time.sleep(2)
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListUserPoolClients item carries the ClientId, ClientName and UserPoolId that
    DescribeUserPoolClient returns for it, and a deleted client leaves both reads together.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-clients-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    names = {}
    for label in ("web portal", "mobile.app", "batch+worker"):
        name = f"{ctx.unique_name('sim2real-')} {label}"
        client_id = idp.create_user_pool_client(UserPoolId=pool_id, ClientName=name)[
            "UserPoolClient"]["ClientId"]
        ctx.on_cleanup(_teardown(
            lambda cid=client_id: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=cid),
            "ResourceNotFoundException"))
        names[client_id] = name

    listed_ids = _listed_ids(idp, pool_id, sorted(names))
    assert listed_ids == sorted(names), (
        f"ListUserPoolClients returned {len(listed_ids)} items; expected each of the "
        f"{len(names)} created clients exactly once"
    )
    listed = _all_clients(idp, pool_id)
    for item in listed:
        described = idp.describe_user_pool_client(
            UserPoolId=pool_id, ClientId=item["ClientId"])["UserPoolClient"]
        pair = [(d.get("ClientName"), d.get("UserPoolId") == pool_id, d.get("ClientId"))
                for d in (item, described)]
        assert pair[0] == pair[1] == (names[item["ClientId"]], True, item["ClientId"]), (
            f"list item and DescribeUserPoolClient disagree: names {pair[0][0]!r} vs "
            f"{pair[1][0]!r}, in this pool {pair[0][1]!r} vs {pair[1][1]!r}"
        )

    dropped = sorted(names)[0]
    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=dropped)
    gone = _refusal(lambda: idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=dropped))
    assert gone == ("ResourceNotFoundException", "User pool client does not exist."), (
        f"DescribeUserPoolClient of the deleted client gave {gone!r}"
    )
    remaining = _listed_ids(idp, pool_id, sorted(set(names) - {dropped}))
    assert remaining == sorted(set(names) - {dropped}), (
        f"after one delete the list holds {len(remaining)} clients, deleted one present: "
        f"{dropped in remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
