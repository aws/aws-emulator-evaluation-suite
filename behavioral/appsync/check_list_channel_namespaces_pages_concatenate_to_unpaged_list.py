"""list-channel-namespaces-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-namespaces-pages-concatenate-to-unpaged-list"
GROUP = "channel-namespaces"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(appsync, api_id: str, size: int | None) -> list[list]:
    pages, token = [], None
    while True:
        kwargs = {"apiId": api_id}
        if size is not None:
            kwargs["maxResults"] = size
        if token:
            kwargs["nextToken"] = token
        page = appsync.list_channel_namespaces(**kwargs)
        pages.append(page["channelNamespaces"])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) <= 10, f"ListChannelNamespaces kept paging past 10 pages: {pages!r}"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListChannelNamespaces in pages of two returns, joined, the same namespaces as one unpaged
    call, each exactly once and with the same members, so a client paging an Event API loses none."""
    appsync = ctx.client("appsync")
    api_id = appsync.create_api(
        name=ctx.unique_name("sim2real-nspage-"),
        eventConfig={
            "authProviders": _IAM,
            "connectionAuthModes": _IAM,
            "defaultPublishAuthModes": _IAM,
            "defaultSubscribeAuthModes": _IAM,
        },
        tags={"sim2real": CHECK},
    )["api"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    created = ["harbor", "meadow", "quarry", "summit", "tundra"]
    for name in created:
        appsync.create_channel_namespace(apiId=api_id, name=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(
            lambda n=name: appsync.delete_channel_namespace(apiId=api_id, name=n),
            "NotFoundException",
        ))

    paged = _pages(appsync, api_id, 2)
    sizes = [len(p) for p in paged]
    assert all(n <= 2 for n in sizes), f"maxResults=2 returned pages of sizes {sizes!r}"
    assert len(paged) >= 3, f"five namespaces in pages of two arrived in {len(paged)} page(s)"
    joined = [ns for page in paged for ns in page]
    joined_names = [ns["name"] for ns in joined]
    assert len(joined_names) == len(set(joined_names)), (
        f"paged listing returned a namespace twice: {joined_names!r}"
    )

    unpaged = [ns for page in _pages(appsync, api_id, None) for ns in page]
    unpaged_names = [ns["name"] for ns in unpaged]
    assert sorted(joined_names) == sorted(unpaged_names) == created, (
        f"paged names {joined_names!r}, unpaged names {unpaged_names!r}, expected {created!r}"
    )
    by_name = {ns["name"]: ns for ns in unpaged}
    for ns in joined:
        assert ns == by_name[ns["name"]], (
            f"{ns['name']!r} differs between a page of two and the unpaged list: "
            f"{ns!r} vs {by_name[ns['name']]!r}"
        )
        assert ns["apiId"] == api_id, f"{ns['name']!r} lists under another API id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
