"""deleted-job-template-is-not-found-and-its-id-is-reusable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-job-template-is-not-found-and-its-id-is-reusable"
GROUP = "job-templates"
SERVICES = ["iot"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_template(iot, template_id):
    try:
        iot.delete_job_template(jobTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed_ids(iot):
    ids = []
    for page in iot.get_paginator("list_job_templates").paginate(PaginationConfig={"PageSize": 50}):
        ids.extend(t["jobTemplateId"] for t in page["jobTemplates"])
    return ids


def _until(read, ok, what, budget_s=60.0):
    """Repeat ``read`` until ``ok(result)``; raise naming ``what`` if it never holds."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a job template is deleted, DescribeJobTemplate and a second DeleteJobTemplate on its id are
    ResourceNotFoundException and the listing drops it; the id can be created again with new content."""
    iot = ctx.client("iot")
    template_id = ctx.unique_name("sim2real-jt-gone-")
    first_doc = {"operation": "restart-agent", "step": 1}
    iot.create_job_template(
        jobTemplateId=template_id,
        description="first incarnation",
        document=json.dumps(first_doc),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=template_id: _drop_template(iot, t))

    live = iot.describe_job_template(jobTemplateId=template_id)
    assert live["description"] == "first incarnation", f"live template description {live['description']!r}"
    assert json.loads(live["document"]) == first_doc, f"live template document {live['document']!r}"

    iot.delete_job_template(jobTemplateId=template_id)

    for op, call in (
        ("DescribeJobTemplate", lambda: iot.describe_job_template(jobTemplateId=template_id)),
        ("DeleteJobTemplate", lambda: iot.delete_job_template(jobTemplateId=template_id)),
    ):
        code, message = _refusal(call)
        assert code == "ResourceNotFoundException", (
            f"{op} on the deleted id answered {code!r}, expected 'ResourceNotFoundException'"
        )
        message = message or ""
        assert message.startswith("Job Template ") and message.endswith(" cannot be found."), (
            f"{op} not-found message {message!r}, expected 'Job Template <id> cannot be found.'"
        )
        assert template_id in message, f"{op} not-found message {message!r} does not name {template_id!r}"

    _until(lambda: _listed_ids(iot), lambda ids: template_id not in ids,
           "ListJobTemplates no longer naming the deleted template")

    second_doc = {"operation": "rotate-logs", "step": 2}
    iot.create_job_template(
        jobTemplateId=template_id,
        description="second incarnation",
        document=json.dumps(second_doc),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=template_id: _drop_template(iot, t))

    again = iot.describe_job_template(jobTemplateId=template_id)
    assert again["jobTemplateId"] == template_id, f"recreated template id {again['jobTemplateId']!r}"
    assert again["description"] == "second incarnation", (
        f"the recreated template kept description {again['description']!r}, expected 'second incarnation'"
    )
    assert json.loads(again["document"]) == second_doc, (
        f"the recreated template has document {again['document']!r}, expected {second_doc!r}"
    )
    assert again["createdAt"] >= live["createdAt"], (
        f"recreated createdAt {again['createdAt']!r} precedes the first one {live['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
