"""describe-opt-out-lists-single-item-pages-concatenate-to-full-listing."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-opt-out-lists-single-item-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["pinpoint-sms-voice-v2"]

_MAX_PAGES = 40
_ARN = re.compile(r"^arn:aws[a-z-]*:sms-voice:[a-z0-9-]+:\d{12}:opt-out-list/[A-Za-z0-9_-]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(client, **kwargs):
    """Each page of DescribeOptOutLists, as a list of names, followed to the last token."""
    pages, token = [], None
    for _ in range(_MAX_PAGES):
        call = dict(kwargs)
        if token:
            call["NextToken"] = token
        page = client.describe_opt_out_lists(**call)
        pages.append([o["OptOutListName"] for o in page.get("OptOutLists") or []])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"DescribeOptOutLists still returned a NextToken after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Opt-out lists paged one at a time come back on separate pages whose concatenation holds
    each list exactly once, the same set the default page size returns.
    """
    client = ctx.client("pinpoint-sms-voice-v2")

    own = []
    for i in range(3):
        name = ctx.unique_name(f"sim2real-oopage{i}-")
        made = client.create_opt_out_list(
            OptOutListName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: client.delete_opt_out_list(OptOutListName=n),
                "ResourceNotFoundException",
            )
        )
        assert made["OptOutListName"] == name, (
            f"created list echoed name {made['OptOutListName']!r}, expected {name!r}"
        )
        assert _ARN.fullmatch(made["OptOutListArn"]), (
            f"OptOutListArn has an unexpected shape: {made['OptOutListArn']!r}"
        )
        own.append(name)

    unpaged = [n for page in _pages(client) for n in page]
    assert set(own) <= set(unpaged), (
        f"the default listing is missing {sorted(set(own) - set(unpaged))!r}"
    )

    single = _pages(client, MaxResults=1)
    oversized = [p for p in single if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages holding more than one list: {oversized!r}"
    flat = [n for page in single for n in page]
    twice = sorted({n for n in own if flat.count(n) > 1})
    assert not twice, f"lists returned on more than one page: {twice!r}"

    own_pages = {i for i, page in enumerate(single) for n in page if n in own}
    assert len(own_pages) == len(own), (
        f"the {len(own)} lists sat on pages {sorted(own_pages)!r}, expected one page each"
    )
    paged_own = sorted(n for n in flat if n in own)
    assert paged_own == sorted(own), (
        f"single-item paging returned {paged_own!r} of the lists, expected {sorted(own)!r}"
    )
    unpaged_own = sorted(n for n in unpaged if n in own)
    assert paged_own == unpaged_own, (
        f"paged listing {paged_own!r} differs from the default listing {unpaged_own!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
