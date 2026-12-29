"""submit-job-container-override-resource-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'submit-job-container-override-resource-type-outside-enum-rejected'
GROUP = 'container-overrides'
SERVICES = ['batch']

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"SubmitJob was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A container override resource requirement whose type is not GPU, MEMORY or VCPU is refused
    with ClientException before the queue is resolved; VCPU and MEMORY pass that rule.
    """
    batch = ctx.client("batch")
    label = ctx.unique_name("sim2real-behav-")
    queue = ctx.unique_name("sim2real-behav-absent-q-")
    name = ctx.unique_name("sim2real-behav-jd-")
    arn = batch.register_job_definition(
        jobDefinitionName=name,
        type="container",
        containerProperties={
            "image": _IMAGE,
            "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
        },
        tags={"sim2real": label},
    )["jobDefinitionArn"]
    ctx.on_cleanup(lambda a=arn: batch.deregister_job_definition(jobDefinition=a))
    assert arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{name}:1", (
        f"jobDefinitionArn is not the revision-1 definition ARN built from the region, account and "
        f"name; got {len(arn)} chars ending {arn[-40:]!r}"
    )

    def submit(kind: str, value: str):
        return lambda: batch.submit_job(
            jobName=ctx.unique_name("sim2real-behav-job-"), jobQueue=queue, jobDefinition=arn,
            containerOverrides={"resourceRequirements": [{"type": kind, "value": value}]},
        )

    for kind, value in (("VCPU", "2"), ("MEMORY", "1024")):
        got = _refusal(submit(kind, value))
        assert got == ("ClientException", f"JobQueue {queue} not found."), (
            f"an override of type {kind} should pass type validation and be refused only for the "
            f"missing queue; got {got!r}"
        )

    outside = _refusal(submit("DISK", "20"))
    assert outside == ("ClientException", "DISK is not a supported type for resourceRequirement."), (
        f"an override of type DISK gave {outside!r}"
    )

    lower = _refusal(submit("vcpu", "2"))
    # The type names are case-sensitive: the lower-case spelling of a valid type is refused too.
    assert lower == ("ClientException", "vcpu is not a supported type for resourceRequirement."), (
        f"an override of type 'vcpu' gave {lower!r}"
    )

    defs = batch.describe_job_definitions(jobDefinitionName=name)["jobDefinitions"]
    assert [(d["revision"], d["status"]) for d in defs] == [(1, "ACTIVE")], (
        f"the definition read back as {[(d['revision'], d['status']) for d in defs]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
