"""job-definition-device-permission-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'job-definition-device-permission-outside-enum-rejected'
GROUP = 'validation'
SERVICES = ['batch']

_HOST_DEVICE = "/dev/fuse"


def _definition(name: str, permissions: list[str]) -> dict:
    """A container job definition exposing one host device with ``permissions``."""
    return {
        "jobDefinitionName": name,
        "type": "container",
        "tags": {"sim2real": CHECK},
        "containerProperties": {
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
            "linuxParameters": {
                "devices": [{"hostPath": _HOST_DEVICE, "containerPath": _HOST_DEVICE, "permissions": permissions}]
            },
        },
    }


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deregister(batch, arn: str):
    """Deregister one revision; one already inactive needs nothing more."""

    def undo() -> None:
        found = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
        if found and found[0]["status"] == "ACTIVE":
            batch.deregister_job_definition(jobDefinition=arn)

    return undo


def _active(batch, name: str) -> list[dict]:
    pages = batch.get_paginator("describe_job_definitions").paginate(jobDefinitionName=name, status="ACTIVE")
    return [d for page in pages for d in page["jobDefinitions"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A device permission outside READ, WRITE and MKNOD is refused and registers no revision,
    while the same definition with all three valid permissions registers and reads back intact.
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-jddev-")
    registered: list[str] = []

    def register(permissions: list[str]) -> dict:
        out = batch.register_job_definition(**_definition(name, permissions))
        registered.append(out["jobDefinitionArn"])
        ctx.on_cleanup(_deregister(batch, out["jobDefinitionArn"]))
        return out

    code, message, request_id = _refusal(lambda: register(["READ", "EXECUTE"]))
    assert code == "ClientException", f"permission EXECUTE answered {code!r}, expected ClientException"
    expected = (
        f"Error executing request, Exception : Invalid permission: EXECUTE for device {_HOST_DEVICE}, "
        f"RequestId: {request_id}"
    )
    assert message == expected, f"permission EXECUTE answered message {message!r}, expected {expected!r}"
    assert _active(batch, name) == [], "the refused registration left an active revision"

    valid = ["READ", "WRITE", "MKNOD"]
    out = register(valid)
    assert out["revision"] == 1, f"the first accepted registration got revision {out['revision']!r}"
    assert out["jobDefinitionArn"] == (
        f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{name}:1"
    ), f"RegisterJobDefinition returned ARN {out['jobDefinitionArn']!r}"
    active = _active(batch, name)
    assert [d["revision"] for d in active] == [1], f"active revisions are {[d['revision'] for d in active]!r}"
    devices = active[0]["containerProperties"]["linuxParameters"]["devices"]
    assert devices == [{"hostPath": _HOST_DEVICE, "containerPath": _HOST_DEVICE, "permissions": valid}], (
        f"the registered device reads back as {devices!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
