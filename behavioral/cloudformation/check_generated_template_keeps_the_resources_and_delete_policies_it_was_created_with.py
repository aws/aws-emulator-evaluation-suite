"""generated-template-keeps-the-resources-and-delete-policies-it-was-created-with."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generated-template-keeps-the-resources-and-delete-policies-it-was-created-with"
GROUP = "iac-generator"
SERVICES = ["cloudformation"]

_LOGICAL = "InboxQueue"
_POLICIES = {"DeletionPolicy": "DELETE", "UpdateReplacePolicy": "DELETE"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_terminal(cfn, name: str, ctx) -> dict:
    """DescribeGeneratedTemplate once the template is COMPLETE or FAILED."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(240.0, left - 90.0))
    while True:
        described = cfn.describe_generated_template(GeneratedTemplateName=name)
        if described["Status"] in ("COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"generated template still {described['Status']!r} at the deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """DescribeGeneratedTemplate returns the name, resource and DELETE policies the create set, and
    the generated template body applies those policies to the resource under its logical id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateGeneratedTemplate.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    queue = ctx.unique_name("sim2real-gtpol-q-")
    name = ctx.unique_name("sim2real-gtpol-")

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": queue})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert url.rstrip("/").split("/")[-2:] == [ctx.account, queue], (
        f"QueueUrl does not end in the account and queue name: {url.rsplit('/', 1)[-1]!r}"
    )

    resource = {"ResourceType": "AWS::SQS::Queue", "LogicalResourceId": _LOGICAL,
                "ResourceIdentifier": {"QueueUrl": url}}
    template_id = cfn.create_generated_template(
        GeneratedTemplateName=name, Resources=[resource], TemplateConfiguration=_POLICIES,
    )["GeneratedTemplateId"]
    ctx.on_cleanup(_teardown(lambda n=name: cfn.delete_generated_template(GeneratedTemplateName=n),
                             "GeneratedTemplateNotFound"))
    shape = rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:generatedTemplate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, template_id), "GeneratedTemplateId is not a generatedTemplate ARN"

    described = _until_terminal(cfn, name, ctx)
    assert described["Status"] == "COMPLETE", f"generated template ended {described['Status']!r}"
    assert (described["GeneratedTemplateId"], described["GeneratedTemplateName"]) == (template_id, name), (
        f"describe names {described['GeneratedTemplateName']!r} under another id"
    )
    assert described.get("TemplateConfiguration") == _POLICIES, (
        f"TemplateConfiguration {described.get('TemplateConfiguration')!r}, expected {_POLICIES!r}"
    )
    rows = [(r.get("ResourceType"), r.get("LogicalResourceId"), r.get("ResourceIdentifier"),
             r.get("ResourceStatus")) for r in described.get("Resources", [])]
    want = [("AWS::SQS::Queue", _LOGICAL, {"QueueUrl": url}, "COMPLETE")]
    assert rows == want, f"Resources (type, logical id, identifier, status) {rows!r}, expected {want!r}"

    got = cfn.get_generated_template(GeneratedTemplateName=name, Format="JSON")
    assert got["Status"] == "COMPLETE", f"GetGeneratedTemplate status {got['Status']!r}"
    body = json.loads(got["TemplateBody"])
    assert sorted(body.get("Resources", {})) == [_LOGICAL], (
        f"template body declares {sorted(body.get('Resources', {}))!r}, expected [{_LOGICAL!r}]"
    )
    declared = body["Resources"][_LOGICAL]
    seen = (declared.get("Type"), declared.get("DeletionPolicy"), declared.get("UpdateReplacePolicy"),
            declared.get("Properties", {}).get("QueueName"))
    assert seen == ("AWS::SQS::Queue", "Delete", "Delete", queue), (
        f"declared (type, deletion, update-replace, queue name) {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
