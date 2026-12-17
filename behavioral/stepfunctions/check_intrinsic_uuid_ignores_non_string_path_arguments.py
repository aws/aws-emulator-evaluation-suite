"""intrinsic-uuid-ignores-non-string-path-arguments."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-uuid-ignores-non-string-path-arguments"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_MINT_STATE = "MintIds"
# One field per JSON type the argument path resolves to; none of them is a string.
_FIELDS = {
    "fromNumber": "States.UUID($.args.number)",
    "fromBoolean": "States.UUID($.args.flag)",
    "fromNull": "States.UUID($.args.nothing)",
    "fromArray": "States.UUID($.args.list)",
    "fromObject": "States.UUID($.args.map)",
}
_ARGS = {"number": 17, "flag": False, "nothing": None, "list": [1, "two"], "map": {"k": "v"}}
_UUID_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, want_s: float) -> float:
    """Seconds a wait may take: ``want_s``, cut to what the check has left, at least 10."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 20.0))


def _trust_only_role(ctx, iam) -> str:
    """A role the service can assume; minting identifiers in Pass states needs no permission."""
    name = ctx.unique_name("sim2real-sfn-uuid-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the workflow and keep describing it until the service says it does not exist."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    limit = _bound(ctx, 180.0)
    deadline = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still present {limit:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _minting_workflow(ctx, sfn, role_arn: str) -> str:
    parameters = {f"{key}.$": expr for key, expr in _FIELDS.items()}
    parameters["argsCopy.$"] = "$.args"
    definition = {
        "StartAt": _MINT_STATE,
        "States": {
            _MINT_STATE: {"Type": "Pass", "Parameters": parameters, "Next": "Minted"},
            "Minted": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-uuid-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A fresh role may not be assumable by the service for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _retire(ctx, sfn, a))
    return arn


def _complete(ctx, sfn, machine: str, document: dict) -> dict:
    """One execution on ``document``, described after it has left RUNNING."""
    started = sfn.start_execution(stateMachineArn=machine, input=json.dumps(document))
    limit = _bound(ctx, 90.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=started["executionArn"])
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {limit:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.UUID takes no arguments, and a path argument resolving to a number, boolean, null,
    array or object does not fail the state: each field still gets its own fresh v4 UUID.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _minting_workflow(ctx, sfn, _trust_only_role(ctx, iam))

    minted = []
    for _ in range(2):
        desc = _complete(ctx, sfn, machine, {"args": _ARGS})
        assert desc["status"] == "SUCCEEDED", (
            f"UUID with non-string arguments ended {desc['status']!r}: {desc.get('error')!r} "
            f"{desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        assert sorted(out) == sorted([*_FIELDS, "argsCopy"]), f"output keys were {sorted(out)!r}"
        assert out["argsCopy"] == _ARGS, f"the arguments reached the state as {out['argsCopy']!r}"
        for key, expr in _FIELDS.items():
            value = out[key]
            assert isinstance(value, str) and _UUID_V4.fullmatch(value), (
                f"{expr} produced {value!r}, not a lowercase version 4 UUID"
            )
            minted.append(value)
    assert len(set(minted)) == len(minted), (
        f"{len(minted)} UUID evaluations over two executions gave {len(set(minted))} distinct values"
    )

    # The role is deleted only after the asynchronously removed workflow is gone.
    _retire(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
