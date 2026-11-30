"""deploy-zip-function-publish-to-latest-published-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-zip-function-publish-to-latest-published-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    "    return {'echo': event.get('word'), 'doubled': event.get('n', 0) * 2}\n"
)


def _template(fn_name: str, publish_latest: bool | None) -> str:
    props = {
        "FunctionName": fn_name,
        "Runtime": "python3.12",
        "Handler": "index.handler",
        "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
        "Code": {"ZipFile": _SOURCE},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if publish_latest is not None:
        props["PublishToLatestPublished"] = publish_latest
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "Resources": {
            "Exec": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": trust,
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": props},
        },
    })


def _status(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack status once it has reached a terminal value."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(5)


def _remove(cfn, stack_id: str):
    """A cleanup deleting the stack that raises unless it ends DELETE_COMPLETE."""

    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        final = _status(cfn, stack_id)
        if final != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {final!r}")

    return undo


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 180.0):
    """A cleanup deleting ``name`` until ``reads`` consecutive reads find it absent."""

    def undo() -> None:
        deadline = time.monotonic() + budget_s
        absent = 0
        while True:
            found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if any(g["logGroupName"] == name for g in found):
                absent = 0
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            else:
                absent += 1
                if absent >= reads:
                    return
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept returning for {budget_s}s")
            time.sleep(5)

    return undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _launch(ctx, cfn, body: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-ltpub-")
    stack_id = cfn.create_stack(StackName=name, TemplateBody=body,
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(_remove(cfn, stack_id))
    return stack_id


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack whose ordinary zip AWS::Lambda::Function sets PublishToLatestPublished fails that
    function with a reason naming the property, rolls back and leaves no function, while the same
    template without the property deploys a function that answers an invoke.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bad_fn = ctx.unique_name("sim2real-xsvc-ltpub-bad-")
    bad_stack = _launch(ctx, cfn, _template(bad_fn, True))
    final = _status(cfn, bad_stack)
    assert final == "ROLLBACK_COMPLETE", f"the stack setting the property ended {final!r}"
    events = cfn.describe_stack_events(StackName=bad_stack)["StackEvents"]
    failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason") or "") for e in events
              if e["ResourceStatus"] == "CREATE_FAILED"]
    assert [lid for lid, _ in failed] == ["Fn"], f"CREATE_FAILED rows were {failed!r}"
    reason = failed[0][1]
    assert "PublishToLatestPublished" in reason, f"the failure reason does not name it: {reason!r}"
    absent = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    bad_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    assert absent == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"reading the refused function answered {absent!r}"
    )

    good_fn = ctx.unique_name("sim2real-xsvc-ltpub-ok-")
    ctx.on_cleanup(_reap_log_group(logs, f"/aws/lambda/{good_fn}"))
    good_stack = _launch(ctx, cfn, _template(good_fn, None))
    final = _status(cfn, good_stack)
    assert final == "CREATE_COMPLETE", f"the same template without the property ended {final!r}"
    resp = lam.invoke(FunctionName=good_fn, Payload=json.dumps({"word": "ping", "n": 21}))
    assert "FunctionError" not in resp, f"the deployed function errored: {resp.get('FunctionError')!r}"
    out = json.loads(resp["Payload"].read())
    assert out == {"echo": "ping", "doubled": 42}, f"the deployed function returned {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
