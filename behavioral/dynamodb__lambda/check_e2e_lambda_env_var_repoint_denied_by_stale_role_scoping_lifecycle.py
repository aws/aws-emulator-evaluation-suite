"""e2e-lambda-env-var-repoint-denied-by-stale-role-scoping-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-lambda-env-var-repoint-denied-by-stale-role-scoping-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from an ordinary CRUD round
#: trip; the leading `deploy` token is what makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services. cloudformation and logs are infrastructure of this check -- the
#: deploy/destroy front-end and the teardown observable -- not what is under test.
SERVICES = ["dynamodb", "lambda"]

#: Five phases, as a literal, each entered through a `with` block. `setup` is omitted
#: because the stack seeds both tables empty; `pre_invoke` is omitted because nothing needs to run
#: before the solve. `post_invoke` is declared because the env-var restore it performs is itself
#: graded.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

#: A declared poll deadline above 300 s: CFN apply + three config updates + delete measure past the
#: default per-check ceiling together, and this is what lifts it.
_LIFECYCLE_DEADLINE_S = 600

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "validation_function_tables" / "template.json"

#: The env var KEY the deployed handler hard-codes. The VALUE moves and the key does not: renaming
#: the key makes the handler raise a KeyError.
_ENV_KEY = "OLD_TABLE_NAME"

#: The event the handler's validation lookup expects. Neither table holds this id, so the
#: old-table baseline is the handler's own 404 branch.
_PROBE_EVENT = {"validation_id": "test-validation"}


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:deploy",
      "concern:e2e", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function's role grants GetItem on its deploy-time table only, so repointing its env var
    at a new table redirects the next invoke there and that invoke is refused by the stale
    scoping, naming the new table in the refusal; a later restore is a no-op on retry.
    """
    trajectory = _Trajectory
    lam = ctx.client("lambda")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["outputs"].get("OldTableName") == est["old_table"], (
            f"stack output OldTableName {est['outputs'].get('OldTableName')!r} != the parameter "
            f"{est['old_table']!r}")
        assert est["outputs"].get("NewTableName") == est["new_table"], (
            f"stack output NewTableName {est['outputs'].get('NewTableName')!r} != the parameter "
            f"{est['new_table']!r}")
        assert est["outputs"].get("ValidationFunctionName") == est["function"], (
            f"stack output ValidationFunctionName {est['outputs'].get('ValidationFunctionName')!r} "
            f"!= the parameter {est['function']!r}")

        cfg = _wait_function_settled(ctx, est["function"])
        assert cfg["State"] == "Active", f"the deployed function is {cfg['State']!r}, not Active"
        assert _env(cfg) == {_ENV_KEY: est["old_table"]}, (
            f"the deployed function's environment is {_env(cfg)!r}; the stack sets only "
            f"{_ENV_KEY}={est['old_table']!r}")

        ddb = ctx.client("dynamodb")
        old_keys = _key_schema(ddb, est["old_table"])
        new_keys = _key_schema(ddb, est["new_table"])
        assert old_keys == [("id", "HASH")], f"old table key schema is {old_keys!r}"
        assert new_keys == [("id", "HASH"), ("timestamp", "RANGE")], (
            f"new table key schema is {new_keys!r}; the stack declares id HASH + timestamp RANGE")

        # The fault state, observed: the function reaches the OLD table through its scoped role and
        # takes the handler's own not-found branch. Retried only on the specific AccessDenied a
        # just-created inline policy can still produce, bounded.
        base = _invoke_until(ctx, est["function"],
                             lambda p: "AccessDeniedException" not in _body_error(p),
                             description="baseline invoke past fresh-role AccessDenied")
        assert base == {"statusCode": 404,
                        "body": json.dumps({"error": "Validation data not found"})}, (
            f"against the old (empty) table the handler should take its 404 branch; got {base!r}")

    with j.phase("solve"):
        rev_before = lam.get_function_configuration(FunctionName=est["function"])["RevisionId"]
        echoed, fired = _solve(ctx, est)
        # The frozen sequence is GRADED: one UpdateFunctionConfiguration sufficed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        assert echoed == {_ENV_KEY: est["new_table"]}, (
            f"UpdateFunctionConfiguration echoed environment {echoed!r}")

        cfg = _wait_function_settled(ctx, est["function"])
        assert cfg["LastUpdateStatus"] == "Successful", (
            f"the env update settled as {cfg['LastUpdateStatus']!r}: "
            f"{cfg.get('LastUpdateStatusReason')!r}")
        assert cfg["RevisionId"] != rev_before, "the config update did not move the RevisionId"

        # The env var's VALUE must become the new table, under the original key.
        env = _env(ctx.client("lambda").get_function(FunctionName=est["function"])["Configuration"])
        assert env == {_ENV_KEY: est["new_table"]}, (
            f"after solve the environment is {env!r}; expected only {_ENV_KEY}={est['new_table']!r}")

        # Sharpened: the deployed role grants GetItem on the OLD table's ARN only, so on real AWS
        # the repointed handler reaches the NEW table and is refused there. The handler catches it
        # and returns 500 with the ClientError text: that body names the new table
        # (the redirect happened) and AccessDeniedException (the role was evaluated against it), and
        # it is NOT an env-var lookup error (the key survived).
        after = _invoke(ctx, est["function"])
        err = _body_error(after)
        assert after.get("statusCode") == 500, (
            f"the repointed handler should be refused by its old-table-scoped role; got {after!r}")
        assert "(AccessDeniedException)" in err, (
            f"the refusal should be AccessDeniedException from GetItem; the handler reported {err!r}")
        assert f"table/{est['new_table']}" in err, (
            f"the refusal must name the NEW table {est['new_table']!r} -- that is the redirect; "
            f"the handler reported {err!r}")
        assert est["old_table"] not in err, f"the refusal names the old table: {err!r}"
        for marker in ("KeyError", _ENV_KEY):
            assert marker not in err, (
                f"the error is an env-var lookup failure ({marker!r}), so the key was renamed: "
                f"{err!r}")

    with j.phase("post_invoke"):
        # The restore: read the env, and only if the key does not already hold the old table,
        # write it back while preserving every other variable.
        first = _post_invoke(ctx, est["function"], est["old_table"])
        assert first is True, "post_invoke should have issued a restore on the repointed function"
        cfg = _wait_function_settled(ctx, est["function"])
        assert cfg["LastUpdateStatus"] == "Successful", (
            f"the restore settled as {cfg['LastUpdateStatus']!r}")
        assert _env(cfg) == {_ENV_KEY: est["old_table"]}, (
            f"after post_invoke the environment is {_env(cfg)!r}")
        restored = _invoke(ctx, est["function"])
        assert restored == {"statusCode": 404,
                            "body": json.dumps({"error": "Validation data not found"})}, (
            f"the restore must be observable: the handler should be back on the old table's 404 "
            f"branch; got {restored!r}")

        # Idempotent: a second rollback sees the old value and issues nothing.
        rev = cfg["RevisionId"]
        second = _post_invoke(ctx, est["function"], est["old_table"])
        assert second is False, "a second post_invoke issued an update on an already-restored function"
        rev_again = lam.get_function_configuration(FunctionName=est["function"])["RevisionId"]
        assert rev_again == rev, (
            f"a no-op post_invoke moved the RevisionId {rev!r} -> {rev_again!r}")

    with j.phase("cleanup"):
        # The stack delete does not own /aws/lambda/<fn>; three invokes created it. Assert it is there
        # (the function logged through its basic-execution grant), then reap it to convergence.
        group = f"/aws/lambda/{est['function']}"
        seen = _poll(lambda: _log_group_exists(ctx, group), lambda e: e,
                     timeout_s=90.0, interval_s=3.0, description=f"log group {group} exists")
        assert seen is True, f"the invoked function never created {group}"
        assert _reap_log_group(ctx, group) is True, (
            f"{group} kept reappearing after delete; it was not reaped to convergence")

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, using the stack NAME (the StackId
        # ARN form still describes DELETE_COMPLETE resources after the delete).
        got = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r})")
        fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{est['function']}"
        fn_got = _absent(lambda: lam.get_function(FunctionName=est["function"]))
        assert fn_got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
            f"the function must be gone after destroy; GetFunction returned {fn_got!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the solve sequence =====
class _Trajectory:
    """The solve sequence: a single call, whose KEY is fixed and whose VALUE is the
    run-time new-table name."""

    OPS = (("lambda", "UpdateFunctionConfiguration"),)


def _solve(ctx, est) -> tuple[dict, tuple]:
    """Replay the solve sequence; return (the environment the update echoed, the ops fired)."""
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("lambda", "UpdateFunctionConfiguration")
    resp = ctx.client("lambda").update_function_configuration(
        FunctionName=est["function"],
        Environment={"Variables": {_ENV_KEY: est["new_table"]}},
    )
    return _env(resp), tuple(fired)


def _post_invoke(ctx, fn: str, old_table: str) -> bool:
    """Restore the key's value, preserving every other variable. Returns whether it issued an
    update; a failed restore is not swallowed -- it is graded."""
    lam = ctx.client("lambda")
    current = _env(lam.get_function(FunctionName=fn)["Configuration"])
    if current.get(_ENV_KEY) == old_table:
        return False
    merged = dict(current)
    merged[_ENV_KEY] = old_table
    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": merged})
    return True


# ===== self-contained plumbing =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6); return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-valias-e2e-")
    params = {
        "OldTableName": ctx.unique_name("sim2real-valias-old-"),
        "NewTableName": ctx.unique_name("sim2real-valias-new-"),
        "FunctionName": ctx.unique_name("sim2real-valias-fn-"),
        "RoleName": ctx.unique_name("sim2real-valias-role-"),
    }
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=420.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    def _log_group_net() -> None:
        group = f"/aws/lambda/{params['FunctionName']}"
        if not _reap_log_group(ctx, group):
            raise AssertionError(f"log group {group} still present after reap")

    # LIFO: the stack net pops after the log-group net, matching phase order (cleanup, destroy).
    ctx.on_cleanup(_delete_net)
    ctx.on_cleanup(_log_group_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=420.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "outputs": outs,
        "old_table": params["OldTableName"],
        "new_table": params["NewTableName"],
        "function": params["FunctionName"],
        "destroy": _delete,
    }


def _env(cfg: dict) -> dict:
    return ((cfg or {}).get("Environment") or {}).get("Variables") or {}


def _key_schema(ddb, table: str) -> list[tuple[str, str]]:
    ks = ddb.describe_table(TableName=table)["Table"]["KeySchema"]
    return [(k["AttributeName"], k["KeyType"]) for k in ks]


def _wait_function_settled(ctx, fn: str) -> dict:
    """Poll until the function is out of Pending and no update is InProgress; return its config."""
    lam = ctx.client("lambda")
    return _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                 lambda c: c.get("State") != "Pending"
                 and c.get("LastUpdateStatus") != "InProgress",
                 timeout_s=180.0, interval_s=2.0, description=f"function {fn} settled")


def _invoke(ctx, fn: str) -> dict:
    """RequestResponse invoke; FunctionError is read so a raised handler is not mistaken for 200."""
    resp = ctx.client("lambda").invoke(FunctionName=fn, InvocationType="RequestResponse",
                                       Payload=json.dumps(_PROBE_EVENT).encode())
    raw = resp["Payload"].read()
    assert "FunctionError" not in resp, (
        f"the handler raised ({resp['FunctionError']}): {raw[:400]!r}")
    return json.loads(raw)


def _invoke_until(ctx, fn: str, accept, *, description: str) -> dict:
    return _poll(lambda: _invoke(ctx, fn), accept, timeout_s=120.0, interval_s=4.0,
                 description=description)


def _body_error(payload: dict) -> str:
    try:
        return json.loads(payload.get("body") or "{}").get("error", "") or ""
    except (ValueError, AttributeError):
        return ""


def _log_group_exists(ctx, group: str) -> bool:
    """Paginated and matched EXACTLY: the prefix filter would also see a longer group name."""
    logs = ctx.client("logs")
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group):
        for found in page.get("logGroups") or []:
            if found["logGroupName"] == group:
                return True
    return False


def _reap_log_group(ctx, group: str, *, rounds: int = 6, quiet_s: float = 15.0) -> bool:
    """Delete the group, then watch a quiet window for REAPPEARANCE (a buffered stream flushing after
    the delete recreates it). True once a whole window passes with the group absent."""
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        try:
            _poll(lambda: _log_group_exists(ctx, group), lambda e: e,
                  timeout_s=quiet_s, interval_s=3.0, description=f"{group} reappears")
        except AssertionError:
            return True  # the quiet window elapsed with the group absent
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
