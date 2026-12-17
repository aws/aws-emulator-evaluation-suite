"""list-generated-templates-summary-agrees-with-describe."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-generated-templates-summary-agrees-with-describe"
GROUP = "iac-generator"
SERVICES = ["cloudformation"]

_SHARED = (
    "CreationTime", "GeneratedTemplateId", "GeneratedTemplateName", "LastUpdatedTime",
    "Status", "StatusReason",
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(cfn, name: str, *, budget_s: float = 180.0) -> dict:
    """Poll DescribeGeneratedTemplate until the template leaves its pending and running states."""
    deadline = time.monotonic() + budget_s
    while True:
        described = cfn.describe_generated_template(GeneratedTemplateName=name)
        if described["Status"] in ("COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"generated template still {described['Status']!r} after {budget_s}s")
        time.sleep(2)


def _listed(cfn, template_id: str) -> list:
    rows, token = [], None
    while True:
        page = cfn.list_generated_templates(**({"NextToken": token} if token else {}))
        rows.extend(s for s in page.get("Summaries", []) if s["GeneratedTemplateId"] == template_id)
        token = page.get("NextToken")
        if not token:
            return rows


def _until_present(read, *, budget_s: float = 60.0):
    """Re-read a listing until it shows the item: a list read just after a write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = read()
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """A settled generated template appears in ListGeneratedTemplates once, with the id, name,
    status, status reason and both timestamps that DescribeGeneratedTemplate reports."""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-gt-agree-")
    template_id = cfn.create_generated_template(GeneratedTemplateName=name)["GeneratedTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: cfn.delete_generated_template(GeneratedTemplateName=name),
        "GeneratedTemplateNotFound",
    ))
    shape = rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:generatedTemplate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, template_id), (
        f"GeneratedTemplateId is not a generatedTemplate ARN: {re.sub(r'[0-9a-f]', 'x', template_id)!r}"
    )

    described = _settled(cfn, name)
    assert described["Status"] == "COMPLETE", (
        f"an empty generated template ended {described['Status']!r}, not COMPLETE"
    )
    assert described["GeneratedTemplateId"] == template_id, (
        "DescribeGeneratedTemplate by name returned an id other than the one CreateGeneratedTemplate gave"
    )
    assert described["GeneratedTemplateName"] == name, (
        f"DescribeGeneratedTemplate returned name {described['GeneratedTemplateName']!r}"
    )

    rows = _until_present(lambda: _listed(cfn, template_id))
    assert len(rows) == 1, f"ListGeneratedTemplates listed the template {len(rows)} times"
    summary = rows[0]
    for read, row in (("ListGeneratedTemplates", summary), ("DescribeGeneratedTemplate", described)):
        for stamp in ("CreationTime", "LastUpdatedTime"):
            assert isinstance(row.get(stamp), datetime.datetime), (
                f"{read} has {stamp} {row.get(stamp)!r}, not a timestamp"
            )
    for member in _SHARED:
        assert summary.get(member) == described.get(member), (
            f"{member}: ListGeneratedTemplates has {summary.get(member)!r}, "
            f"DescribeGeneratedTemplate has {described.get(member)!r}"
        )
    assert summary.get("NumberOfResources") == 0, (
        f"a template created with no resources lists NumberOfResources {summary.get('NumberOfResources')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
