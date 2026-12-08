"""job-definition-unsupported-resource-requirement-type-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-definition-unsupported-resource-requirement-type-refused"
GROUP = "validation"
SERVICES = ["batch"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _container(first_type: str) -> dict:
    return {
        "image": _IMAGE,
        "command": ["true"],
        "resourceRequirements": [{"type": first_type, "value": "1"}, {"type": "MEMORY", "value": "512"}],
    }


def _refusal(fn) -> tuple[str, str, str]:
    """Code, message and request id of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deregister_if_active(batch, arn: str) -> None:
    found = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    if found and found[0]["status"] == "ACTIVE":
        batch.deregister_job_definition(jobDefinition=arn)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A container job definition naming a resource requirement type outside GPU, VCPU and MEMORY,
    or VCPU in lower case, is refused and registers nothing; the same definition with VCPU registers
    as revision 1, reads back ACTIVE with its requirements, and reads INACTIVE once deregistered."""
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-batch-jd-")

    for bad in ("DISK", "vcpu"):
        code, msg, rid = _refusal(
            lambda t=bad: batch.register_job_definition(
                jobDefinitionName=name, type="container", containerProperties=_container(t)
            )
        )
        assert code == "ClientException", f"type {bad!r}: expected ClientException, got {code!r}"
        expected = (
            f"Error executing request, Exception : {bad} is not a supported type for "
            f"resourceRequirement., RequestId: {rid}"
        )
        assert msg == expected, f"type {bad!r}: message {msg!r}, expected {expected!r}"

    before = batch.describe_job_definitions(jobDefinitionName=name)["jobDefinitions"]
    assert before == [], f"a refused registration left definitions behind: {before!r}"

    made = batch.register_job_definition(
        jobDefinitionName=name, type="container", containerProperties=_container("VCPU")
    )
    arn = made["jobDefinitionArn"]
    ctx.on_cleanup(lambda a=arn: _deregister_if_active(batch, a))
    expected_arn = f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{name}:1"
    assert arn == expected_arn, f"jobDefinitionArn has shape {arn.rsplit(':', 1)[-1]!r}, expected revision 1"
    assert made["revision"] == 1, f"first registration got revision {made['revision']!r}"

    read = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    assert len(read) == 1 and read[0]["status"] == "ACTIVE", f"read after register: {read!r}"
    reqs = sorted((r["type"], r["value"]) for r in read[0]["containerProperties"]["resourceRequirements"])
    assert reqs == [("MEMORY", "512"), ("VCPU", "1")], f"stored resourceRequirements {reqs!r}"

    batch.deregister_job_definition(jobDefinition=arn)
    gone = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    assert [d["status"] for d in gone] == ["INACTIVE"], f"read after deregister: {[d['status'] for d in gone]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
