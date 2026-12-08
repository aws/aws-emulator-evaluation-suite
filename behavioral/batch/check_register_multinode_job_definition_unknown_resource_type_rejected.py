"""register-multinode-job-definition-unknown-resource-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-multinode-job-definition-unknown-resource-type-rejected"
GROUP = "job-definitions"
SERVICES = ["batch"]

_TAGS = {"sim2real": "register-multinode-job-definition-unknown-resource-type-rejected"}
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _revisions(batch, name):
    """Every revision of the named definition, any status, across pages."""
    out, token = [], None
    while True:
        kwargs = {"jobDefinitionName": name}
        if token:
            kwargs["nextToken"] = token
        page = batch.describe_job_definitions(**kwargs)
        out.extend(page["jobDefinitions"])
        token = page.get("nextToken")
        if not token:
            return out


def _deregister_all(batch, name):
    for revision in _revisions(batch, name):
        if revision["status"] == "ACTIVE":
            batch.deregister_job_definition(jobDefinition=revision["jobDefinitionArn"])


def _definition(name, extra):
    """A two-node definition whose node range asks for 1 vCPU plus the ``extra`` (type, value) pairs."""
    return dict(
        jobDefinitionName=name,
        type="multinode",
        nodeProperties={
            "numNodes": 2,
            "mainNode": 0,
            "nodeRangeProperties": [{
                "targetNodes": "0:1",
                "container": {
                    "image": _IMAGE,
                    "command": ["echo", "node"],
                    "resourceRequirements": [
                        {"type": "VCPU", "value": "1"},
                        *({"type": kind, "value": value} for kind, value in extra),
                    ],
                },
            }],
        },
        tags=dict(_TAGS),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterJobDefinition refuses a multinode node range resource type outside GPU, VCPU and
    MEMORY and registers no revision, while the same definition with MEMORY, and with MEMORY and
    GPU, each registers revision 1 and reads back the requested types.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_ResourceRequirement.html
    """
    batch = ctx.client("batch")
    refused_name = ctx.unique_name("sim2real-behav-batch-mnpx-")
    try:
        accepted = batch.register_job_definition(**_definition(refused_name, [("STORAGE", "512")]))
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        request_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        ctx.on_cleanup(lambda: _deregister_all(batch, refused_name))
        raise AssertionError(f"a node range asking for STORAGE was registered: {accepted!r}")
    assert code == "ClientException", f"type STORAGE was refused with {code!r}, not ClientException"
    expected = (
        "Error executing request, Exception : STORAGE is not a supported type for "
        f"resourceRequirement., RequestId: {request_id}"
    )
    assert message == expected, f"type STORAGE was refused with message {message!r}, expected {expected!r}"
    assert _revisions(batch, refused_name) == [], (
        f"the refused request registered revisions: {_revisions(batch, refused_name)!r}"
    )

    name = ctx.unique_name("sim2real-behav-batch-mnp-")
    created = batch.register_job_definition(**_definition(name, [("MEMORY", "512")]))
    ctx.on_cleanup(lambda: _deregister_all(batch, name))
    assert created["revision"] == 1, f"the first registration answered revision {created['revision']!r}"
    arn_prefix = f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/"
    assert created["jobDefinitionArn"] == f"{arn_prefix}{name}:1", (
        f"registration answered ARN {created['jobDefinitionArn']!r}, expected the name at revision 1"
    )
    revisions = _revisions(batch, name)
    assert [r["revision"] for r in revisions] == [1], (
        f"the definition lists revisions {[r['revision'] for r in revisions]!r}, expected [1]"
    )
    node_range = revisions[0]["nodeProperties"]["nodeRangeProperties"][0]
    requirements = sorted((r["type"], r["value"]) for r in node_range["container"]["resourceRequirements"])
    assert requirements == [("MEMORY", "512"), ("VCPU", "1")], (
        f"the node range reads back requirements {requirements!r}"
    )

    gpu_name = ctx.unique_name("sim2real-behav-batch-mng-")
    gpu_created = batch.register_job_definition(**_definition(gpu_name, [("MEMORY", "512"), ("GPU", "1")]))
    ctx.on_cleanup(lambda: _deregister_all(batch, gpu_name))
    assert gpu_created["revision"] == 1, f"the GPU registration answered revision {gpu_created['revision']!r}"
    assert gpu_created["jobDefinitionArn"] == f"{arn_prefix}{gpu_name}:1", (
        f"the GPU registration answered ARN {gpu_created['jobDefinitionArn']!r}, expected the name at revision 1"
    )
    gpu_revisions = _revisions(batch, gpu_name)
    assert [r["revision"] for r in gpu_revisions] == [1], (
        f"the GPU definition lists revisions {[r['revision'] for r in gpu_revisions]!r}, expected [1]"
    )
    gpu_range = gpu_revisions[0]["nodeProperties"]["nodeRangeProperties"][0]
    gpu_requirements = sorted((r["type"], r["value"]) for r in gpu_range["container"]["resourceRequirements"])
    assert gpu_requirements == [("GPU", "1"), ("MEMORY", "512"), ("VCPU", "1")], (
        f"the GPU node range reads back requirements {gpu_requirements!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
