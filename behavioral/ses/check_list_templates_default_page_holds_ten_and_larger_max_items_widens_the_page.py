"""list-templates-default-page-holds-ten-and-larger-max-items-widens-the-page."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-templates-default-page-holds-ten-and-larger-max-items-widens-the-page"
GROUP = "templates"
SERVICES = ["ses"]

_OWN = 11


def _drop_template(ses, name: str):
    def undo() -> None:
        try:
            ses.delete_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist":
                raise

    return undo


def _pages(ses, **kwargs) -> list[dict]:
    """Every ListTemplates page, following NextToken to the end."""
    pages = []
    token = None
    while True:
        args = dict(kwargs)
        if token:
            args["NextToken"] = token
        page = ses.list_templates(**args)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
        # fixed-wait: ListTemplates admits one call per second.
        time.sleep(1.1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTemplates without MaxItems pages ten templates at a time, and a MaxItems of 150 is
    accepted and returns a first page wider than ten, each own template listed exactly once.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ListTemplates.html
    """
    ses = ctx.client("ses")
    prefix = ctx.unique_name("sim2real-ltpg-")
    own = [f"{prefix}-{i:02d}" for i in range(_OWN)]
    for name in own:
        ses.create_template(Template={
            "TemplateName": name,
            "SubjectPart": "Order {{id}}",
            "TextPart": "Order {{id}} is ready.",
        })
        ctx.on_cleanup(_drop_template(ses, name))

    default_pages = _pages(ses)
    for i, page in enumerate(default_pages):
        size = len(page["TemplatesMetadata"])
        if page.get("NextToken"):
            assert size == 10, f"default page {i} carried a NextToken with {size} entries, not 10"
        else:
            assert size <= 10, f"the last default page held {size} entries, more than 10"
    assert len(default_pages) >= 2, (
        f"with at least {_OWN} templates the default listing needs a second page; "
        f"got {len(default_pages)} page(s)"
    )
    listed = [m["Name"] for p in default_pages for m in p["TemplatesMetadata"]]
    for name in own:
        assert listed.count(name) == 1, (
            f"template {name!r} appeared {listed.count(name)} time(s) across the default pages"
        )
    for meta in (m for p in default_pages for m in p["TemplatesMetadata"] if m["Name"] in own):
        assert meta.get("CreatedTimestamp") is not None, f"metadata lacks CreatedTimestamp: {meta!r}"

    # fixed-wait: ListTemplates admits one call per second.
    time.sleep(1.1)
    wide_pages = _pages(ses, MaxItems=150)
    first_size = len(wide_pages[0]["TemplatesMetadata"])
    assert first_size >= _OWN, (
        f"MaxItems=150 over at least {_OWN} templates returned a first page of {first_size}"
    )
    wide_listed = [m["Name"] for p in wide_pages for m in p["TemplatesMetadata"]]
    for name in own:
        assert wide_listed.count(name) == 1, (
            f"template {name!r} appeared {wide_listed.count(name)} time(s) with MaxItems=150"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
