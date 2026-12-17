"""register-task-definition-neuron-device-count-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-neuron-device-count-rejected"
GROUP = "task-definition"
SERVICES = ["ecs"]

# Registered only, never run.
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _revisions(ecs, family: str) -> list:
    arns = []
    for status in ("ACTIVE", "INACTIVE"):
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status=status):
            arns += [a for a in page["taskDefinitionArns"] if a.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family]
    return arns


def _retire_family(ecs, family: str) -> None:
    """Deregister each ACTIVE revision of ``family``, then delete every revision."""
    for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE"):
        for arn in page["taskDefinitionArns"]:
            if arn.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family:
                ecs.deregister_task_definition(taskDefinition=arn)
    arns = _revisions(ecs, family)
    for i in range(0, len(arns), 10):
        ecs.delete_task_definitions(taskDefinitions=arns[i : i + 10])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTaskDefinition refuses a NeuronDevice requirement whose value is a device count rather
    than ALL, and one on an EC2-compatible definition, registering nothing; a Managed Instances
    definition asking for ALL registers and reads back."""
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecsneuron-")
    ctx.on_cleanup(lambda: _retire_family(ecs, family))

    def _register(value: str, compatibility: str = "MANAGED_INSTANCES") -> dict:
        return ecs.register_task_definition(
            family=family,
            requiresCompatibilities=[compatibility],
            networkMode="awsvpc",
            containerDefinitions=[
                {
                    "name": "infer",
                    "image": _IMAGE,
                    "memory": 512,
                    "essential": True,
                    "resourceRequirements": [{"type": "NeuronDevice", "value": value}],
                }
            ],
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    refused = _refusal(lambda: _register("1"))
    assert refused == ("ClientException", "NeuronDevice resource only supports value 'ALL'."), (
        f"a NeuronDevice requirement of '1' was refused with {refused!r}"
    )
    on_ec2 = _refusal(lambda: _register("ALL", "EC2"))
    assert on_ec2 == (
        "ClientException",
        "Tasks using the EC2 launch type do not support NeuronDevice resource requirements.",
    ), f"a NeuronDevice requirement on an EC2-compatible definition was refused with {on_ec2!r}"
    left = _revisions(ecs, family)
    assert left == [], f"the refused registrations left {len(left)} revision(s) in the family"

    registered = _register("ALL")["taskDefinition"]
    assert registered["revision"] == 1, f"the first accepted registration is revision {registered['revision']!r}"
    described = ecs.describe_task_definition(taskDefinition=registered["taskDefinitionArn"])["taskDefinition"]
    wanted = [{"type": "NeuronDevice", "value": "ALL"}]
    got = described["containerDefinitions"][0].get("resourceRequirements")
    assert got == wanted, f"DescribeTaskDefinition reads resourceRequirements {got!r}, registered {wanted!r}"
    assert _revisions(ecs, family) == [registered["taskDefinitionArn"]], (
        "the family does not hold exactly the one accepted revision"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
