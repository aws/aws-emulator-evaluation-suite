"""cloudcontrol-created-iot-job-template-serves-iot-reads-then-delete-removes-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-created-iot-job-template-serves-iot-reads-then-delete-removes-it"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the read to be refused, but it answered: {result!r}")


def _settle(cc, token: str, budget_s: float = 120.0) -> dict:
    """Poll a Cloud Control request by its token until it leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _template_ids(iot) -> list:
    ids, kw = [], {}
    while True:
        page = iot.list_job_templates(**kw)
        ids.extend(t["jobTemplateId"] for t in page["jobTemplates"])
        if not page.get("nextToken"):
            return ids
        kw["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::IoT::JobTemplate created through Cloud Control is the template IoT describes and
    lists, with its document and tag; Cloud Control's delete removes it from IoT.
    """
    iot = ctx.client("iot")
    cc = ctx.client("cloudcontrol")
    template_id = ctx.unique_name("sim2real-xsvc-ccjtl-")
    document = {"steps": ["inspect", "report"]}

    ctx.on_cleanup(_teardown(lambda: iot.delete_job_template(jobTemplateId=template_id),
                             "ResourceNotFoundException"))
    started = cc.create_resource(
        TypeName="AWS::IoT::JobTemplate",
        DesiredState=json.dumps({
            "JobTemplateId": template_id,
            "Description": "maintenance sweep",
            "Document": json.dumps(document),
            "Tags": [{"Key": "sim2real", "Value": template_id}],
        }),
    )["ProgressEvent"]
    event = _settle(cc, started["RequestToken"])
    assert (event["OperationStatus"], event["Identifier"]) == ("SUCCESS", template_id), (
        f"create ended {event!r}"
    )

    described = iot.describe_job_template(jobTemplateId=template_id)
    arn = f"arn:{described['jobTemplateArn'].split(':')[1]}:iot:{ctx.region}:{ctx.account}" \
          f":jobtemplate/{template_id}"
    got = (described["jobTemplateArn"], described["description"],
           json.loads(described["document"]))
    assert got == (arn, "maintenance sweep", document), f"IoT describes the template as {got!r}"
    tag_list = iot.list_tags_for_resource(resourceArn=arn)["tags"]
    assert tag_list == [{"Key": "sim2real", "Value": template_id}], f"IoT tags {tag_list!r}"
    deadline = time.monotonic() + 60
    while template_id not in _template_ids(iot):
        assert time.monotonic() < deadline, "ListJobTemplates never lists the created template"
        time.sleep(2)

    started = cc.delete_resource(TypeName="AWS::IoT::JobTemplate", Identifier=template_id)
    event = _settle(cc, started["ProgressEvent"]["RequestToken"])
    assert event["OperationStatus"] == "SUCCESS", f"delete ended {event!r}"

    code, message = _refusal(lambda: iot.describe_job_template(jobTemplateId=template_id))
    assert code == "ResourceNotFoundException", f"describe after delete answered code {code!r}"
    message = message or ""
    assert (message.startswith("Job Template ") and message.endswith(" cannot be found.")
            and template_id in message), f"unexpected not-found message: {message!r}"
    deadline = time.monotonic() + 60
    while template_id in _template_ids(iot):
        assert time.monotonic() < deadline, "ListJobTemplates still lists the deleted template"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
