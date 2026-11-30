"""cfnuf-update-failed-reason-wraps-lambdas-updatealias-rejection-verbatim."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-update-failed-reason-wraps-lambdas-updatealias-rejection-verbatim"
GROUP = "update-failed"
SERVICES = ["cloudformation", "lambda"]

#: CloudFormation wraps the underlying SDK exception's str() in this template, then appends its
#: own "(RequestToken: ..., HandlerErrorCode: ...)" — observed verbatim against real AWS.
_HANDLER_MSG_PREFIX = 'Resource handler returned message: "'


@tags("axis:happy-path", "concern:representation", "concern:deploy", "plane:control", "cap:c3")
def run(ctx) -> None:
    """CloudFormation's UPDATE_FAILED reason for a Lambda alias resource wraps Lambda's own
    UpdateAlias rejection message unchanged, and classifies it with the same HandlerErrorCode
    regardless of which alias or version triggered it.
    """
    lam = ctx.client("lambda")
    stack = _Stack(ctx, ctx.unique_name("sim2real-cfnuf-"))
    assert stack.create(_template(stack.name, [None, None])) == "CREATE_COMPLETE", (
        f"the carved stack did not create: {stack.status()!r}")
    want = {"Fn0Alias": "593", "Fn1Alias": "268"}
    assert _break_aliases(stack, [want["Fn0Alias"], want["Fn1Alias"]]) == "UPDATE_FAILED", (
        f"status {stack.status()!r}")

    cfn_reasons = {e["LogicalResourceId"]: e["ResourceStatusReason"] for e in stack.events()
                   if e["ResourceStatus"] == "UPDATE_FAILED" and e["LogicalResourceId"] in want}
    for lid, ver in want.items():
        fn = f"{stack.name}-{lid[:-5].lower()}"
        cfn_reason = cfn_reasons.get(lid) or ""
        assert cfn_reason.startswith(_HANDLER_MSG_PREFIX), (
            f"{lid}: UPDATE_FAILED reason does not open with CloudFormation's handler-message "
            f"wrapper {_HANDLER_MSG_PREFIX!r}: {cfn_reason!r}")
        cfn_msg = cfn_reason[len(_HANDLER_MSG_PREFIX):].split(" (Service:")[0]
        handler_code = re.search(r"HandlerErrorCode: (\w+)\)$", cfn_reason)

        code, direct_msg = _error(lambda fn=fn, ver=ver: lam.update_alias(
            FunctionName=fn, Name=_ALIAS, FunctionVersion=ver))
        assert code == "ResourceNotFoundException", (
            f"Lambda's own UpdateAlias on {fn!r} with FunctionVersion={ver!r} raised {code!r}, "
            f"not ResourceNotFoundException")
        assert direct_msg and direct_msg == cfn_msg, (
            f"{lid}: CloudFormation's UPDATE_FAILED reason wraps message {cfn_msg!r}; Lambda's "
            f"own UpdateAlias called directly with the identical FunctionVersion={ver!r} raises "
            f"{direct_msg!r} — CloudFormation is expected to carry it unchanged")
        assert handler_code and handler_code.group(1) == "NotFound", (
            f"{lid}: CloudFormation classifies Lambda's {code} as HandlerErrorCode="
            f"{handler_code and handler_code.group(1)!r}, not 'NotFound': {cfn_reason!r}")


# ===== self-contained plumbing =====
#: A stub handler (no business logic): the alias, not the code,
#: is under test.
_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"

#: The alias name both aliases share. A per-function name, not an account-global one, and
#: deliberately the reserved-looking spelling without the `$`.
_ALIAS = "LATEST"

#: Worst case measured for one stack transition is a create-time rollback that deletes a function
#: and a role (181 s); a create or an alias update is 8-40 s.
_STACK_DEADLINE_S = 600


def _template(tok: str, versions, *, description: str | None = None, second: bool = False) -> str:
    """The alias stack: one role, and per entry of `versions` a function, a published
    Version and an alias named LATEST.

    An entry of None points the alias at `!GetAtt FnNVersion.Version` (the correct form); the
    string "v2" points it at a second Version resource (present only with second=True); any other
    string is a hardcoded literal version number — the fault. The role carries NO policy,
    so an invocation can write no log group and nothing outlives the stack.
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
    """The error code fn() raises, or "" when it succeeds — for asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return ""


class _Stack:
    """One carved stack under a unique name, its delete registered BEFORE the create."""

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
        if self.status().endswith("_IN_PROGRESS"):
            self.wait()
        if self.delete() != 0:
            raise AssertionError(f"stack {self.name} did not reach DELETE_COMPLETE")


def _since(events: list[dict], marker_status: str, logical_id: str) -> list[dict]:
    """The events from the LAST `marker_status` event of `logical_id` onward (one operation)."""
    idx = [i for i, e in enumerate(events)
           if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == marker_status]
    assert idx, (f"no {marker_status} event for {logical_id!r}; events were "
                 f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in events]!r}")
    return events[idx[-1]:]


def _break_aliases(stack: _Stack, literals: list[str]) -> str:
    """Breaks the stack: hardcode a nonexistent version into every alias and update with
    rollback disabled. Returns the terminal status."""
    return stack.update(_template(stack.name, literals), DisableRollback=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
