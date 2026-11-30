"""cfnuf-create-with-missing-alias-version-and-rollback-disabled-keeps-its-resources."""

from __future__ import annotations

import json

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-create-with-missing-alias-version-and-rollback-disabled-keeps-its-resources"
GROUP = "create-failed"
SERVICES = ["cloudformation", "lambda"]


@tags("axis:happy-path", "concern:negative-classes", "concern:deploy", "plane:control", "cap:c3", "cap:c4")
def run(ctx) -> None:
    """A new stack whose alias hardcodes a missing version, created with rollback disabled, lands
    CREATE_FAILED keeping its function and Version; UpdateStack without the flag is refused, and
    RollbackStack then deletes everything, after which the stack cannot be updated.
    """
    lam = ctx.client("lambda")
    stack = _Stack(ctx, ctx.unique_name("sim2real-cfnuf-"))
    fn = f"{stack.name}-fn0"
    final = stack.create(_template(stack.name, ["7"]), DisableRollback=True)
    assert final == "CREATE_FAILED", f"a create with a missing alias version reached {final!r}"
    assert stack.resources() == {"Role": "CREATE_COMPLETE", "Fn0": "CREATE_COMPLETE",
                                 "Fn0Version": "CREATE_COMPLETE", "Fn0Alias": "CREATE_FAILED"}, (
        f"resources kept by the failed create: {stack.resources()!r}")
    got = lam.get_function(FunctionName=fn)["Configuration"]["FunctionName"]
    assert got == fn, f"Lambda does not show the kept function: {got!r}"

    stack_id = stack.describe()["StackId"]
    code, msg = _error(lambda: stack.cfn.update_stack(
        StackName=stack.name, TemplateBody=_template(stack.name, [None]),
        Capabilities=["CAPABILITY_IAM"]))
    assert code == "ValidationError", (
        f"UpdateStack on CREATE_FAILED without DisableRollback was answered {code!r}: {msg!r}")
    expected = ("This stack is currently in a non-terminal [CREATE_FAILED] state. To update the "
                "stack from this state, please use the disable-rollback parameter with update-stack "
                "API. To rollback to the last known good state, use the rollback-stack API")
    assert msg == expected, f"UpdateStack on CREATE_FAILED message {msg!r}, expected {expected!r}"

    stack.cfn.rollback_stack(StackName=stack.name)
    assert stack.wait() == "ROLLBACK_COMPLETE", f"RollbackStack from CREATE_FAILED reached {stack.status()!r}"
    gone, gone_msg = _error(lambda: lam.get_function(FunctionName=fn))
    assert gone == "ResourceNotFoundException", (
        f"after ROLLBACK_COMPLETE Lambda still resolves {fn!r} (got {gone!r})")
    expected = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    assert gone_msg == expected, f"GetFunction message {gone_msg!r}, expected {expected!r}"
    code, msg = _error(lambda: stack.cfn.update_stack(
        StackName=stack.name, TemplateBody=_template(stack.name, [None]),
        Capabilities=["CAPABILITY_IAM"], DisableRollback=True))
    assert code == "ValidationError", f"UpdateStack on ROLLBACK_COMPLETE was answered {code!r}: {msg!r}"
    expected = f"Stack:{stack_id} is in ROLLBACK_COMPLETE state and can not be updated."
    assert msg == expected, f"UpdateStack on ROLLBACK_COMPLETE message {msg!r}, expected {expected!r}"


#: A stub handler: the alias, not the code, is under test.
_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"

#: A per-function alias name, deliberately the reserved-looking spelling without the `$`.
_ALIAS = "LATEST"

#: The slowest stack transition, a create-time rollback deleting a function and a role, takes
#: ~181 s; a create or an alias update takes 8-40 s.
_STACK_DEADLINE_S = 600


def _template(tok: str, versions, *, description: str | None = None, second: bool = False) -> str:
    """One role and, per entry of `versions`, a function, a published Version and an alias LATEST.

    None points the alias at `!GetAtt FnNVersion.Version`; "v2" at a second Version (second=True);
    any other string is a hardcoded version number. The role has no policy, so no log group is made.
    """
    res: dict = {"Role": {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}}}}
    outputs: dict = {}
    for i, v in enumerate(versions):
        fn = f"Fn{i}"
        res[fn] = {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": f"{tok}-fn{i}", "Runtime": "python3.11", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Code": {"ZipFile": _SRC}}}
        res[f"{fn}Version"] = {"Type": "AWS::Lambda::Version",
                               "Properties": {"FunctionName": {"Ref": fn}}}
        if second:
            res[f"{fn}Version2"] = {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": fn}, "Description": "redeploy"}}
        if v is None:
            ver = {"Fn::GetAtt": [f"{fn}Version", "Version"]}
        elif v == "v2":
            ver = {"Fn::GetAtt": [f"{fn}Version2", "Version"]}
        else:
            ver = v
        alias = {"FunctionName": {"Ref": fn}, "Name": _ALIAS, "FunctionVersion": ver}
        if description is not None:
            alias["Description"] = description
        res[f"{fn}Alias"] = {"Type": "AWS::Lambda::Alias", "Properties": alias}
        outputs[f"{fn}Arn"] = {"Value": {"Fn::GetAtt": [fn, "Arn"]}}
        outputs[f"{fn}AliasArn"] = {"Value": {"Ref": f"{fn}Alias"}}
        outputs[f"{fn}VersionArn"] = {"Value": {"Ref": f"{fn}Version"}}
        outputs[f"{fn}VersionNumber"] = {"Value": {"Fn::GetAtt": [f"{fn}Version", "Version"]}}
        outputs[f"{fn}AliasLogicalId"] = {"Value": f"{fn}Alias"}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outputs})


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an absence."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


class _Stack:
    """One stack under a unique name, its delete registered BEFORE the create."""

    def __init__(self, ctx, tok: str) -> None:
        self.ctx, self.name, self.cfn = ctx, tok, ctx.client("cloudformation")
        self._deleted: int | None = None

    def create(self, body: str, **kw) -> str:
        self.ctx.on_cleanup(self._delete_net)
        self.cfn.create_stack(StackName=self.name, TemplateBody=body,
                              Capabilities=["CAPABILITY_IAM"],
                              Tags=[{"Key": "sim2real", "Value": CHECK}], **kw)
        return self.wait()

    def update(self, body: str, **kw) -> str:
        self.cfn.update_stack(StackName=self.name, TemplateBody=body,
                              Capabilities=["CAPABILITY_IAM"], **kw)
        return self.wait()

    def status(self) -> str:
        try:
            return self.cfn.describe_stacks(StackName=self.name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise

    def wait(self) -> str:
        """Poll to ANY terminal status, so a wrong one is reported rather than timed out."""
        return _poll(self.status, lambda s: not s.endswith("_IN_PROGRESS"),
                     timeout_s=_STACK_DEADLINE_S, interval_s=4.0,
                     description=f"stack {self.name} reached a terminal status")

    def describe(self) -> dict:
        return self.cfn.describe_stacks(StackName=self.name)["Stacks"][0]

    def outputs(self) -> dict:
        return {o["OutputKey"]: o["OutputValue"] for o in self.describe().get("Outputs") or []}

    def resources(self) -> dict:
        return {r["LogicalResourceId"]: r["ResourceStatus"] for r in
                self.cfn.describe_stack_resources(StackName=self.name)["StackResources"]}

    def events(self) -> list[dict]:
        """Every event, OLDEST first (the API pages newest first)."""
        out: list[dict] = []
        for page in self.cfn.get_paginator("describe_stack_events").paginate(StackName=self.name):
            out.extend(page["StackEvents"])
        return list(reversed(out))

    def template(self, stage: str = "Original") -> dict:
        body = self.cfn.get_template(StackName=self.name, TemplateStage=stage)["TemplateBody"]
        return body if isinstance(body, dict) else json.loads(body)

    def delete(self) -> int:
        """Idempotent-once by state; 0 when the stack no longer describes."""
        if self._deleted is not None:
            return self._deleted
        if self.status() == "GONE":
            self._deleted = 0
            return 0
        self.cfn.delete_stack(StackName=self.name)
        final = _poll(self.status, lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=_STACK_DEADLINE_S, interval_s=4.0,
                      description=f"stack {self.name} deleted")
        self._deleted = 0 if final == "GONE" else 1
        return self._deleted

    def _delete_net(self) -> None:
        try:
            if self.status().endswith("_IN_PROGRESS"):
                self.wait()
            if self.delete() != 0:
                raise RuntimeError(f"stack {self.name} did not reach DELETE_COMPLETE")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {self.name}: {type(exc).__name__}: {exc}"
                ) from exc


def _since(events: list[dict], marker_status: str, logical_id: str) -> list[dict]:
    """The events from the LAST `marker_status` event of `logical_id` onward (one operation)."""
    idx = [i for i, e in enumerate(events)
           if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == marker_status]
    assert idx, (f"no {marker_status} event for {logical_id!r}; events were "
                 f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in events]!r}")
    return events[idx[-1]:]


def _break_aliases(stack: _Stack, literals: list[str]) -> str:
    """Hardcode a nonexistent version into every alias and update with rollback disabled; return
    the terminal status."""
    return stack.update(_template(stack.name, literals), DisableRollback=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
