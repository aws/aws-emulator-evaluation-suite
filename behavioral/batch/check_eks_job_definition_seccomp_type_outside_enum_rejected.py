"""eks-job-definition-seccomp-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-job-definition-seccomp-type-outside-enum-rejected"
GROUP = "job-definitions"
SERVICES = ["batch"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_LABEL = {"sim2real": "eks-job-definition-seccomp-type"}


def _pod(seccomp_type: str) -> dict:
    """An EKS pod with one container whose security context names ``seccomp_type``."""
    return {
        "podProperties": {
            "containers": [
                {
                    "name": "probe",
                    "image": _IMAGE,
                    "command": ["/bin/true"],
                    "resources": {"limits": {"cpu": "0.25", "memory": "256Mi"}},
                    "securityContext": {"seccompProfile": {"type": seccomp_type}},
                }
            ]
        }
    }


def _refusal(fn):
    """``(code, message, request_id)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the registration was expected to be refused but returned {answer!r}")


def _active_revisions(batch, name: str) -> list:
    found = []
    for page in batch.get_paginator("describe_job_definitions").paginate(
        jobDefinitionName=name, status="ACTIVE"
    ):
        found.extend(page["jobDefinitions"])
    return found


def _deregister_all(batch, name: str) -> None:
    """Deregister every ACTIVE revision of ``name``, whichever registration made it."""
    for revision in _active_revisions(batch, name):
        batch.deregister_job_definition(jobDefinition=revision["jobDefinitionArn"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EKS job definition whose seccomp profile type is outside RuntimeDefault, Localhost and
    Unconfined, or differs from one only in case, is refused and registers nothing, while the same
    definition with RuntimeDefault registers and reads the profile back.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_EksSeccompProfile.html
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-batch-seccomp-")
    ctx.on_cleanup(lambda: _deregister_all(batch, name))

    for bad in ("Restricted", "runtimedefault"):
        code, message, request_id = _refusal(
            lambda bad=bad: batch.register_job_definition(
                jobDefinitionName=name, type="container", eksProperties=_pod(bad), tags=dict(_LABEL)
            )
        )
        assert code == "ClientException", f"seccomp type {bad!r} was refused with {code!r}"
        want = (
            "Error executing request, Exception : Unsupported seccomp profile type., "
            f"RequestId: {request_id}"
        )
        assert message == want, f"seccomp type {bad!r} was refused with {message!r}, expected {want!r}"

    leftover = _active_revisions(batch, name)
    assert leftover == [], f"refused registrations left active revisions: {leftover!r}"

    made = batch.register_job_definition(
        jobDefinitionName=name, type="container", eksProperties=_pod("RuntimeDefault"), tags=dict(_LABEL)
    )
    arn = made["jobDefinitionArn"]
    assert made["revision"] == 1, f"the first accepted registration got revision {made['revision']!r}"

    active = _active_revisions(batch, name)
    assert [d["jobDefinitionArn"] for d in active] == [arn], (
        f"active revisions are {[d['jobDefinitionArn'] for d in active]!r}, expected only {arn!r}"
    )
    container = active[0]["eksProperties"]["podProperties"]["containers"][0]
    profile = container.get("securityContext", {}).get("seccompProfile")
    assert profile == {"type": "RuntimeDefault"}, f"the stored seccomp profile reads {profile!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
