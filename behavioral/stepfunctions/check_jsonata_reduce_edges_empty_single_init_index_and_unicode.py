"""jsonata-reduce-edges-empty-single-init-index-and-unicode."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-reduce-edges-empty-single-init-index-and-unicode"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_FOLD = "function($acc, $x){ $acc * 10 + $x }"
_INDEX = "function($acc, $x, $i){ $acc + $i }"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float, floor_s: float = 15.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _delete_and_wait(ctx, sfn, arn: str) -> None:
    """Delete the state machine, then read until it is not found."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 240.0, 5.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still reads as {status!r}")
        time.sleep(1)


def _new_machine(ctx, sfn, definition: dict) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-foldrole-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-fold-")
    # IAM exposes no signal that a new role is assumable yet, so its first use is retried.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _delete_and_wait(ctx, sfn, a))
    return arn


def _run_to_end(ctx, sfn, arn: str, document: dict) -> dict:
    exe = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("fold-"), input=json.dumps(document)
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda e=exe: sfn.stop_execution(executionArn=e), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the $reduce execution did not leave RUNNING before its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $reduce is undefined on an empty array without an initial value, returns a lone
    element without calling the function, folds left from the initial value, passes indexes from 1
    or 0 depending on it, and concatenates multi-byte strings in fold order.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Fold",
        "States": {
            "Fold": {
                "Type": "Pass",
                "Output": {
                    "emptyBare": f"{{% $exists($reduce($states.input.none, {_FOLD})) %}}",
                    "emptySeeded": f"{{% $reduce($states.input.none, {_FOLD}, 42) %}}",
                    "lone": f"{{% $reduce($states.input.lone, {_FOLD}) %}}",
                    "loneSeeded": f"{{% $reduce($states.input.lone, {_FOLD}, 1) %}}",
                    "digits": f"{{% $reduce($states.input.digits, {_FOLD}) %}}",
                    "indexBare": f"{{% $reduce($states.input.tens, {_INDEX}) %}}",
                    "indexSeeded": f"{{% $reduce($states.input.tens, {_INDEX}, 0) %}}",
                    "whole": "{% $reduce($states.input.tens, "
                    "function($acc, $x, $i, $all){ $count($all) }, 0) %}",
                    "glyphs": "{% $reduce($states.input.glyphs, "
                    "function($acc, $x){ $x & $acc }) %}",
                },
                "End": True,
            }
        },
    }
    machine = _new_machine(ctx, sfn, definition)
    document = {
        "none": [],
        "lone": [5],
        "digits": [1, 2, 3, 4],
        "tens": [10, 20, 30],
        "glyphs": ["é", "ß", "中", "😀"],
    }
    desc = _run_to_end(ctx, sfn, machine, document)
    assert desc["status"] == "SUCCEEDED", (
        f"$reduce execution status {desc['status']!r}, error {desc.get('error')!r}, "
        f"cause {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    expected = {
        "emptyBare": False,
        "emptySeeded": 42,
        "lone": 5,
        "loneSeeded": 15,
        "digits": 1234,
        "indexBare": 13,
        "indexSeeded": 3,
        "whole": 3,
        "glyphs": "😀中ßé",
    }
    assert out == expected, f"$reduce produced {out!r}, expected {expected!r}"
    assert out["emptyBare"] is False, f"empty unseeded $reduce existed: {out['emptyBare']!r}"

    # Reversing the input reverses the left fold, so the result follows the data.
    document2 = dict(document, digits=[4, 3, 2, 1], glyphs=["😀", "a"])
    desc2 = _run_to_end(ctx, sfn, machine, document2)
    assert desc2["status"] == "SUCCEEDED", f"second $reduce execution ended {desc2['status']!r}"
    out2 = json.loads(desc2["output"])
    assert (out2["digits"], out2["glyphs"]) == (4321, "a😀"), (
        f"reversed inputs folded to digits={out2.get('digits')!r} glyphs={out2.get('glyphs')!r}, "
        "expected 4321 and 'a😀'"
    )

    # Deleted in the body so the role's cleanup runs only after the machine is gone.
    _delete_and_wait(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
