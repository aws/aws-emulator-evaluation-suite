"""list-job-templates-summary-agrees-with-describe-job-template."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-templates-summary-agrees-with-describe-job-template"
GROUP = "job-templates"
SERVICES = ["iot"]

_FIELDS = ("jobTemplateArn", "jobTemplateId", "description", "createdAt")


def _forget(iot, template_id):
    try:
        iot.delete_job_template(jobTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _summaries(iot, wanted):
    """ListJobTemplates summaries for the ids in ``wanted``, read across every page."""
    found = {}
    for page in iot.get_paginator("list_job_templates").paginate(PaginationConfig={"PageSize": 25}):
        for item in page["jobTemplates"]:
            if item["jobTemplateId"] in wanted:
                found[item["jobTemplateId"]] = item
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListJobTemplates summary carries the same jobTemplateArn, jobTemplateId, description
    and createdAt that DescribeJobTemplate returns for that template."""
    iot = ctx.client("iot")
    specs = {
        ctx.unique_name("sim2real-jtsum-a-"): "summary twin alpha",
        ctx.unique_name("sim2real-jtsum-b-"): "summary twin beta",
    }
    for template_id, text in specs.items():
        iot.create_job_template(
            jobTemplateId=template_id,
            description=text,
            document=json.dumps({"operation": "noop", "label": text}),
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda t=template_id: _forget(iot, t))

    deadline = time.monotonic() + 60
    while True:
        listed = _summaries(iot, set(specs))
        if set(listed) == set(specs):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListJobTemplates showed only {sorted(listed)!r} of {sorted(specs)!r}")
        time.sleep(2)

    for template_id, text in specs.items():
        described = iot.describe_job_template(jobTemplateId=template_id)
        summary = listed[template_id]
        want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:jobtemplate/{template_id}"
        assert described["jobTemplateArn"] == want_arn, (
            f"DescribeJobTemplate ARN has the wrong shape: {described['jobTemplateArn']!r}"
        )
        assert described["description"] == text, f"described description {described['description']!r}, expected {text!r}"
        for side, view in (("ListJobTemplates", summary), ("DescribeJobTemplate", described)):
            assert isinstance(view["createdAt"], datetime), (
                f"{side} createdAt is {type(view['createdAt']).__name__}, expected a timestamp"
            )
        for field in _FIELDS:
            assert summary[field] == described[field], (
                f"{field} differs for one template: list {summary[field]!r}, describe {described[field]!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
