"""list-extension-associations-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-extension-associations-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "appconfig-extension-association-paging"}
_APP_COUNT = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _walk(ac, ext_arn, page_size):
    """Every page of ListExtensionAssociations for ``ext_arn`` at ``page_size``, as id lists."""
    pages = []
    kwargs = {"ExtensionIdentifier": ext_arn, "MaxResults": page_size}
    for _ in range(20):
        resp = ac.list_extension_associations(**kwargs)
        pages.append([item["Id"] for item in resp["Items"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token
    raise AssertionError(f"paging at MaxResults={page_size} did not end in 20 pages: {pages!r}")


def _settled(ac, ext_arn, want, timeout_s=60.0):
    """Poll the unpaged list until it holds exactly ``want``; return its ids."""
    deadline = time.monotonic() + timeout_s
    while True:
        ids = [i for page in _walk(ac, ext_arn, 50) for i in page]
        if sorted(ids) == sorted(want):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"unpaged list holds {sorted(ids)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Pages of one at a time concatenate to the unpaged association list with no id twice.

    Each page holds at most MaxResults items, and a token the service never issued is refused.
    """
    ac = ctx.client("appconfig")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bus_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"

    ext = ac.create_extension(
        Name=ctx.unique_name("sim2real-acext-page-"),
        Description="sim2real association paging",
        Actions={"ON_DEPLOYMENT_COMPLETE": [{"Name": "notify", "Uri": bus_arn}]},
        Tags=_TAGS,
    )
    ext_id, ext_arn = ext["Id"], ext["Arn"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_extension(ExtensionIdentifier=ext_id),
                             "ResourceNotFoundException"))

    association_ids = []
    for n in range(_APP_COUNT):
        app = ac.create_application(Name=ctx.unique_name(f"sim2real-acapp-page{n}-"), Tags=_TAGS)
        ctx.on_cleanup(_teardown(lambda a=app["Id"]: ac.delete_application(ApplicationId=a),
                                 "ResourceNotFoundException"))
        app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app['Id']}"
        assoc = ac.create_extension_association(
            ExtensionIdentifier=ext_arn, ResourceIdentifier=app_arn, Tags=_TAGS
        )
        ctx.on_cleanup(_teardown(
            lambda i=assoc["Id"]: ac.delete_extension_association(ExtensionAssociationId=i),
            "ResourceNotFoundException"))
        association_ids.append(assoc["Id"])

    unpaged = _settled(ac, ext_arn, association_ids)
    assert len(unpaged) == len(set(unpaged)) == _APP_COUNT, f"unpaged list ids {unpaged!r}"

    pages = _walk(ac, ext_arn, 1)
    oversized = [p for p in pages if len(p) > 1]
    assert oversized == [], f"pages over MaxResults=1: {oversized!r}"
    flat = [i for page in pages for i in page]
    assert len(flat) == len(set(flat)), f"an association appeared on two pages: {pages!r}"
    assert sorted(flat) == sorted(unpaged), (
        f"pages concatenate to {sorted(flat)!r}, the unpaged list is {sorted(unpaged)!r}"
    )

    two = _walk(ac, ext_arn, 2)
    assert [len(p) for p in two][:1] == [2], f"MaxResults=2 first page sizes {two!r}"
    assert sorted(i for p in two for i in p) == sorted(unpaged), f"MaxResults=2 pages {two!r}"

    unissued = "sim2real-never-issued-token"
    got = _refusal(lambda: ac.list_extension_associations(
        ExtensionIdentifier=ext_arn, MaxResults=1, NextToken=unissued))
    want = ("BadRequestException", f"Invalid nextToken parameter {unissued}.")
    assert got == want, f"unissued NextToken gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
