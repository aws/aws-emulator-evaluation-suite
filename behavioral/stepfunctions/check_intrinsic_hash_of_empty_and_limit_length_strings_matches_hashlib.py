"""intrinsic-hash-of-empty-and-limit-length-strings-matches-hashlib."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-of-empty-and-limit-length-strings-matches-hashlib"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

# The guide caps the hashed data at 10,000 characters; a two-byte character makes a
# character-counted limit distinguishable from a byte-counted one.
_LIMIT_CHARS = 10_000
_FIELDS = {
    "empty_sha256": ("$.empty", "SHA-256", "sha256"),
    "empty_md5": ("$.empty", "MD5", "md5"),
    "one_sha1": ("$.one", "SHA-1", "sha1"),
    "limit_sha512": ("$.limit", "SHA-512", "sha512"),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; a Pass-only machine needs no permissions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hashedge-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_budget(ctx, 45.0)
    while True:
        try:
            # Every execution already ended, so a DELETING machine no longer assumes the role.
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine neither DELETING nor gone after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-hashedge-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
    return arn


def _finish(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and poll it to a terminal status."""
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("digest-"),
                                 input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait; last read {desc!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Hash of an empty string, a one-character string and a 10,000-character non-ASCII
    string each returns the lowercase hex digest of the UTF-8 bytes.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    params = {f"{key}.$": f"States.Hash({path}, '{alg}')"
              for key, (path, alg, _) in _FIELDS.items()}
    definition = {
        "StartAt": "Digest",
        "States": {"Digest": {"Type": "Pass", "Parameters": params, "End": True}},
    }
    sm_arn = _machine(ctx, sfn, role_arn, definition)

    payload = {"empty": "", "one": "z", "limit": "\u00fc" * _LIMIT_CHARS}
    done = _finish(ctx, sfn, sm_arn, payload)
    assert done["status"] == "SUCCEEDED", (
        f"hashing the edge strings must succeed, got {done['status']!r} "
        f"error={done.get('error')!r} cause={(done.get('cause') or '')[:300]!r}"
    )
    out = json.loads(done["output"])
    assert sorted(out) == sorted(_FIELDS), f"output keys were {sorted(out)!r}"
    for key, (path, alg, py) in _FIELDS.items():
        want = hashlib.new(py, payload[path[2:]].encode("utf-8")).hexdigest()
        assert out[key] == want, (
            f"States.Hash({path}, {alg!r}) returned {out[key]!r}; the UTF-8 digest is {want!r}"
        )
    assert out["empty_sha256"] != out["empty_md5"], f"two algorithms collided on '': {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
