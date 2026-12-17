"""list-job-templates-single-item-pages-cover-each-template-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-templates-single-item-pages-cover-each-template-once"
GROUP = "pagination"
SERVICES = ["iot"]

_MAX_PAGES = 200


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


def _template_ids(iot, max_results: int | None) -> tuple[list[str], int]:
    """Every jobTemplateId ListJobTemplates returns, following nextToken; also the page count."""
    ids: list[str] = []
    token = None
    pages = 0
    while True:
        kwargs = {}
        if max_results is not None:
            kwargs["maxResults"] = max_results
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_templates(**kwargs)
        pages += 1
        if max_results is not None:
            assert len(page["jobTemplates"]) <= max_results, (
                f"a page asked for {max_results} templates held {len(page['jobTemplates'])}"
            )
        ids.extend(t["jobTemplateId"] for t in page["jobTemplates"])
        token = page.get("nextToken")
        if not token:
            return ids, pages
        assert pages < _MAX_PAGES, f"ListJobTemplates still returned a nextToken after {pages} pages"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListJobTemplates read one template per page through nextToken yields exactly the templates
    of an unpaged read, in the same order and each once, so a paging client misses none.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListJobTemplates.html
    """
    iot = ctx.client("iot")
    base = ctx.unique_name("sim2real-pgjt-")
    own = [f"{base}-{i}" for i in range(3)]
    for template_id in own:
        iot.create_job_template(
            jobTemplateId=template_id,
            description=f"paging template {template_id}",
            document=json.dumps({"step": template_id}),
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(
            lambda t=template_id: iot.delete_job_template(jobTemplateId=t),
            "ResourceNotFoundException",
        ))

    deadline = time.monotonic() + 60
    while True:
        unpaged, _ = _template_ids(iot, None)
        paged, pages = _template_ids(iot, 1)
        if set(own) <= set(unpaged) and set(own) <= set(paged):
            break
        assert time.monotonic() < deadline, (
            f"after 60 s the unpaged listing held {sorted(set(own) & set(unpaged))!r} and the "
            f"paged walk {sorted(set(own) & set(paged))!r} of {own!r}"
        )
        time.sleep(2)

    own_paged = [t for t in paged if t in own]
    own_unpaged = [t for t in unpaged if t in own]

    assert pages >= len(own), f"{len(own)} templates at maxResults 1 came back in {pages} page(s)"
    assert len(own_paged) == len(set(own_paged)), (
        f"a template appeared on more than one page: {own_paged!r}"
    )
    assert sorted(own_paged) == sorted(own), (
        f"paging returned {sorted(own_paged)!r}, expected every created template {sorted(own)!r}"
    )
    assert own_paged == own_unpaged, (
        f"paged order {own_paged!r} differs from the unpaged order {own_unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
