"""list-generated-templates-single-item-pages-match-the-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-generated-templates-single-item-pages-match-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["cloudformation"]


def _forget(cfn, name):
    try:
        cfn.delete_generated_template(GeneratedTemplateName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "GeneratedTemplateNotFound":
            raise


def _pages(cfn, size):
    """Each ListGeneratedTemplates page at MaxResults ``size``, as lists of (id, name) pairs."""
    out, token = [], None
    for _ in range(1200):
        req = {"MaxResults": size}
        if token:
            req["NextToken"] = token
        resp = cfn.list_generated_templates(**req)
        out.append([(s["GeneratedTemplateId"], s["GeneratedTemplateName"]) for s in resp["Summaries"]])
        token = resp.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListGeneratedTemplates kept issuing NextToken past 1200 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """ListGeneratedTemplates at MaxResults=1 returns at most one summary per page, and the pages
    together list each created template exactly once, the same set the unpaged listing returns.
    """
    cfn = ctx.client("cloudformation")
    made = {}
    for _ in range(3):
        name = ctx.unique_name("sim2real-gtpage-")
        arn = cfn.create_generated_template(GeneratedTemplateName=name)["GeneratedTemplateId"]
        ctx.on_cleanup(lambda n=name: _forget(cfn, n))
        made[arn] = name

    deadline = time.monotonic() + 120
    while True:
        unpaged = [row for page in _pages(cfn, 100) for row in page]
        seen = {arn for arn, _ in unpaged if arn in made}
        if seen == set(made) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == set(made), f"the unpaged listing shows {len(seen)} of the 3 created templates"
    full = sorted(row for row in unpaged if row[0] in made)

    single = _pages(cfn, 1)
    oversize = [len(p) for p in single if len(p) > 1]
    assert oversize == [], f"MaxResults=1 answered pages of {oversize!r} summaries"
    own_pages = [p for p in single if p and p[0][0] in made]
    assert len(own_pages) == 3, f"{len(own_pages)} single-item pages carried a created template, expected 3"
    paged = sorted(row for page in own_pages for row in page)
    assert paged == full, (
        f"single-item pages listed {[n for _, n in paged]!r}; the unpaged list had {[n for _, n in full]!r}"
    )
    assert {name for _, name in paged} == set(made.values()), (
        f"paged names {[n for _, n in paged]!r} differ from the names created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
