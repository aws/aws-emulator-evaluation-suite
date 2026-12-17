"""job-template-duplicate-id-rejected-keeps-original."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-template-duplicate-id-rejected-keeps-original"
GROUP = "job-template"
SERVICES = ["iot"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_FIRST = json.dumps({"operation": "reboot", "delaySeconds": 10})
_SECOND = json.dumps({"operation": "factory-reset"})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateJobTemplate on an id already in use is refused with ConflictException and leaves the
    existing template's description, document and timeout untouched; once that template is
    deleted, the identical create succeeds.
    """
    iot = ctx.client("iot")
    template_id = ctx.unique_name("sim2real-jobtpl-dup-")

    iot.create_job_template(
        jobTemplateId=template_id,
        description="original reboot template",
        document=_FIRST,
        timeoutConfig={"inProgressTimeoutInMinutes": 15},
        tags=_TAG,
    )
    ctx.on_cleanup(_teardown(
        lambda t=template_id: iot.delete_job_template(jobTemplateId=t), "ResourceNotFoundException"
    ))

    def second_create():
        return iot.create_job_template(
            jobTemplateId=template_id,
            description="replacement reset template",
            document=_SECOND,
            timeoutConfig={"inProgressTimeoutInMinutes": 45},
            tags=_TAG,
        )

    code, message = _refusal(second_create)
    assert code == "ConflictException", f"a second CreateJobTemplate on a used id answered {code!r}"
    assert message.startswith("Job Template ") and message.endswith(" already exists."), (
        f"the ConflictException message was {message!r}"
    )

    kept = iot.describe_job_template(jobTemplateId=template_id)
    assert kept["description"] == "original reboot template", (
        f"the refused create changed the description to {kept['description']!r}"
    )
    assert json.loads(kept["document"]) == json.loads(_FIRST), (
        f"the refused create changed the document to {kept['document']!r}"
    )
    assert kept["timeoutConfig"] == {"inProgressTimeoutInMinutes": 15}, (
        f"the refused create changed the timeout to {kept['timeoutConfig']!r}"
    )

    iot.delete_job_template(jobTemplateId=template_id)
    code, message = _refusal(lambda: iot.describe_job_template(jobTemplateId=template_id))
    assert code == "ResourceNotFoundException", f"Describe of the deleted template answered {code!r}"
    assert message.startswith("Job Template ") and message.endswith(" cannot be found."), (
        f"the ResourceNotFoundException message was {message!r}"
    )

    second_create()
    reused = iot.describe_job_template(jobTemplateId=template_id)
    assert reused["description"] == "replacement reset template", (
        f"the create on the freed id stored description {reused['description']!r}"
    )
    assert json.loads(reused["document"]) == json.loads(_SECOND), (
        f"the create on the freed id stored document {reused['document']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
