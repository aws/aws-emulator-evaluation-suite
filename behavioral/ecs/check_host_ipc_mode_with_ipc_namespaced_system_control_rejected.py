"""host-ipc-mode-with-ipc-namespaced-system-control-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "host-ipc-mode-with-ipc-namespaced-system-control-rejected"
GROUP = "task-definition-namespaces"
SERVICES = ["ecs"]

# One of the kernel parameters the guide names as IPC-namespaced, and a network-namespaced one.
_IPC_SYSCTL = {"namespace": "kernel.shmmax", "value": "68719476736"}
_NET_SYSCTL = {"namespace": "net.ipv4.tcp_keepalive_time", "value": "300"}


def _refused(fn):
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the request was accepted: {answer!r}")


def _drop_revision(ecs, arn: str):
    """Cleanup for one revision: deregister when active, then delete it."""

    def undo() -> None:
        status = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
        if status == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if status != "DELETE_IN_PROGRESS":
            ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


def _family_arns(ctx, ecs, family: str, *, until_holds: str | None) -> list:
    """Active revisions of ``family``, re-read until ``until_holds`` lists (a new one may trail)."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    stop_at = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        arns = []
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
            arns.extend(a for a in page["taskDefinitionArns"] if a.split("/")[-1].rsplit(":", 1)[0] == family)
        if until_holds is None or until_holds in arns:
            return sorted(arns)
        if time.monotonic() > stop_at:
            raise AssertionError(f"the new revision never listed; the family lists {arns!r}")
        time.sleep(1.0)


def _retire_active(ecs, family: str):
    """Cleanup for a revision a refused request should never have kept: retire any active one."""

    def undo() -> None:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE"):
            for arn in page["taskDefinitionArns"]:
                if arn.split("/")[-1].rsplit(":", 1)[0] == family:
                    ecs.deregister_task_definition(taskDefinition=arn)
                    ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A task in host IPC mode refuses an IPC-namespaced systemControl such as kernel.shmmax, while
    task IPC mode takes the same control and host mode still takes a network-namespaced one.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    host_family = ctx.unique_name("sim2real-ipc-host-")
    task_family = ctx.unique_name("sim2real-ipc-task-")

    def register(family: str, mode: str, control: dict):
        return ecs.register_task_definition(
            family=family,
            networkMode="bridge",
            ipcMode=mode,
            containerDefinitions=[{
                "name": "worker",
                "image": f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family}:v1",
                "memory": 128,
                "essential": True,
                "systemControls": [control],
            }],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]

    # Positive control: host IPC mode with a network-namespaced control registers.
    net = register(host_family, "host", _NET_SYSCTL)
    ctx.on_cleanup(_drop_revision(ecs, net["taskDefinitionArn"]))

    # The one break: the control is IPC-namespaced instead.
    ctx.on_cleanup(_retire_active(ecs, host_family))
    got = _refused(lambda: register(host_family, "host", _IPC_SYSCTL))
    expected = (
        "ClientException",
        "Specifying 'systemControls' with an ipc namespace is not allowed when ipcMode is set to 'HOST'. "
        "Change the value and try again.",
    )
    assert got == expected, f"host mode with kernel.shmmax answered {got!r}, expected {expected!r}"

    held = _family_arns(ctx, ecs, host_family, until_holds=net["taskDefinitionArn"])
    assert held == [net["taskDefinitionArn"]], (
        f"after the refusal the host family lists {len(held)} revision(s), expected only the control: {held!r}"
    )

    # The legal neighbour: the same control under task IPC mode registers and reads back.
    shared = register(task_family, "task", _IPC_SYSCTL)
    ctx.on_cleanup(_drop_revision(ecs, shared["taskDefinitionArn"]))
    back = ecs.describe_task_definition(taskDefinition=shared["taskDefinitionArn"])["taskDefinition"]
    seen = (back.get("ipcMode"), back["containerDefinitions"][0].get("systemControls"))
    assert seen == ("task", [_IPC_SYSCTL]), f"the task-mode revision reads back {seen!r}"

    host_back = ecs.describe_task_definition(taskDefinition=net["taskDefinitionArn"])["taskDefinition"]
    host_seen = (host_back.get("ipcMode"), host_back["containerDefinitions"][0].get("systemControls"))
    assert host_seen == ("host", [_NET_SYSCTL]), f"the host-mode control revision reads back {host_seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
