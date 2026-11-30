"""list-images-owner-amazon-returns-amazon-owned-versions-absent-from-self."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-images-owner-amazon-returns-amazon-owned-versions-absent-from-self"
GROUP = "control-plane"
SERVICES = ["imagebuilder"]

_NAME_FILTER = [{"name": "name", "values": ["Amazon Linux 2 x86"]}]


def _collect_name_filtered(ib, owner, *, max_pages=60):
    """Page ListImages(owner=owner, filters=_NAME_FILTER) until a match surfaces or pages run out.

    ListImages applies the name filter lazily per page, so a page can be empty with a
    nextToken still pending; this stops at the first non-empty page or exhaustion.
    """
    items = []
    token = None
    for _ in range(max_pages):
        kwargs = {"owner": owner, "filters": _NAME_FILTER, "maxResults": 25}
        if token:
            kwargs["nextToken"] = token
        resp = ib.list_images(**kwargs)
        items.extend(resp["imageVersionList"])
        token = resp.get("nextToken")
        if items or not token:
            break
    return items


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListImages(owner=Amazon) filtered by an Amazon-published name reports versions AWS
    owns, each under the exact 'aws'-account image ARN; the identical filter under owner=Self
    reports none of them.
    """
    ib = ctx.client("imagebuilder")

    wanted = _NAME_FILTER[0]["values"][0]
    amazon_versions = _collect_name_filtered(ib, "Amazon")
    # An exact set: an empty answer, a foreign name or a non-Amazon owner all fail it.
    owners_and_names = {(v["owner"], v["name"]) for v in amazon_versions}
    assert owners_and_names == {("Amazon", wanted)}, (
        f"expected only Amazon-owned versions named {wanted!r}, got {sorted(owners_and_names)!r}"
    )
    for version in amazon_versions:
        expected_arn = (
            f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/{version['version']}"
        )
        assert version["arn"] == expected_arn, (
            f"expected the AWS-owned image ARN {expected_arn!r}, got {version['arn']!r}"
        )

    self_versions = _collect_name_filtered(ib, "Self")
    assert self_versions == [], (
        f"expected no image this account owns under the name "
        f"{_NAME_FILTER[0]['values'][0]!r}, got {self_versions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
