"""deploy-lambda-codesigningconfig-template-written-arn-rejected-at-execution-twin-attaches-minted-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-codesigningconfig-template-written-arn-rejected-at-execution-twin-attaches-minted-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
# A well-formed config id that Lambda never issued.
_WRITTEN_ID = "csc-0b0b0b0b0b0b0b0b0"


def _settled(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once no *_IN_PROGRESS status remains (REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack is {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down(cf, stack_id: str) -> None:
    """DeleteStack, then wait for DELETE_COMPLETE; a stack that ends otherwise raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    state = _settled(cf, stack_id)["StackStatus"]
    if state != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {state!r}")


def _plan(ctx, cf, name: str, body: str) -> tuple:
    """(stack id, change set id) of a CREATE change set, once its status is final."""
    made = cf.create_change_set(StackName=name, ChangeSetName="sim2real-plan",
                                ChangeSetType="CREATE", TemplateBody=body,
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _tear_down(cf, made["StackId"]))
    deadline = time.monotonic() + 240
    while cf.describe_change_set(ChangeSetName=made["Id"])["Status"] in (
            "CREATE_PENDING", "CREATE_IN_PROGRESS"):
        if time.monotonic() > deadline:
            raise AssertionError("the change set did not settle in 240s")
        time.sleep(2)
    return made["StackId"], made["Id"]


def _validation_failures(cf, change_set_id: str) -> list:
    """(logical id, path) of every VALIDATION_ERROR operation event the change set has."""
    found, token = [], None
    while True:
        page = cf.describe_events(ChangeSetName=change_set_id,
                                  **({"NextToken": token} if token else {}))
        found += [(e.get("LogicalResourceId"), e.get("ValidationPath"))
                  for e in page.get("OperationEvents", [])
                  if e.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _refused(fn) -> tuple:
    """(code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _expect_not_found(got: tuple, head: str, tail: str) -> None:
    """``got`` is ResourceNotFoundException whose message wraps the named ARN in ``head``/``tail``."""
    code, message = got
    assert (code == "ResourceNotFoundException" and message.startswith(head)
            and message.endswith(tail)), (
        f"refused with {code!r}; message opens with {head!r}: {message.startswith(head)!r}, "
        f"closes with {tail!r}: {message.endswith(tail)!r}")


def _template(publisher: str, fn_name: str, written_arn: str | None) -> str:
    """A config, and a function bound to it by Ref; ``written_arn`` sets the read-only ARN."""
    config = {
        "AllowedPublishers": {"SigningProfileVersionArns": [publisher]},
        "CodeSigningPolicies": {"UntrustedArtifactOnDeployment": "Warn"},
    }
    if written_arn is not None:
        config["CodeSigningConfigArn"] = written_arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Signing": {"Type": "AWS::Lambda::CodeSigningConfig", "Properties": config},
            "Worker": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Exec", "Arn"]}, "Code": {"ZipFile": _SOURCE},
                "CodeSigningConfigArn": {"Ref": "Signing"}}},
        },
        "Outputs": {
            "ByRef": {"Value": {"Ref": "Signing"}},
            "ByGetAtt": {"Value": {"Fn::GetAtt": ["Signing", "CodeSigningConfigArn"]}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CodeSigningConfigArn written in a template passes change-set validation but fails the
    create and rolls back; without it, Ref and GetAtt give the ARN Lambda binds to the function.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-codesigningconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = ctx.unique_name("sim2real-xsvc-cscarn-")
    publisher = (f"arn:{partition}:signer:{ctx.region}:{ctx.account}:/signing-profiles/"
                 f"{base.replace('-', '')[:60]}/fghij67890")
    config_prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:code-signing-config:"

    # positive control: the template leaves the ARN to the service
    good_fn = f"{base}-g"
    good_stack, good_set = _plan(ctx, cf, f"{base}-good", _template(publisher, good_fn, None))
    assert cf.describe_change_set(ChangeSetName=good_set)["Status"] == "CREATE_COMPLETE", (
        "the control change set did not reach CREATE_COMPLETE")
    cf.execute_change_set(ChangeSetName=good_set)
    good = _settled(cf, good_stack)
    assert good["StackStatus"] == "CREATE_COMPLETE", f"the control ended {good['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in good.get("Outputs", [])}
    assert out["ByRef"] == out["ByGetAtt"], "Ref and GetAtt CodeSigningConfigArn disagree"
    assert out["ByRef"].startswith(config_prefix), (
        "Ref of the config is not a code-signing-config ARN in this account and Region")
    bound = lam.get_function_code_signing_config(FunctionName=good_fn)
    assert (bound["CodeSigningConfigArn"], bound["FunctionName"]) == (out["ByRef"], good_fn), (
        f"Lambda binds the control function to a different config: "
        f"{bound['CodeSigningConfigArn'] == out['ByRef']!r}, function {bound['FunctionName']!r}")

    # break one thing: the template writes a config ARN of its own
    written = f"{config_prefix}{_WRITTEN_ID}"
    bad_fn = f"{base}-refused"
    bad_stack, bad_set = _plan(ctx, cf, f"{base}-bad", _template(publisher, bad_fn, written))
    proposal = cf.describe_change_set(ChangeSetName=bad_set)
    assert (proposal["Status"], proposal["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the change set writing the ARN is {(proposal['Status'], proposal['ExecutionStatus'])!r}")
    rows = _validation_failures(cf, bad_set)
    assert rows == [], f"validation flagged the written ARN: {rows!r}"
    cf.execute_change_set(ChangeSetName=bad_set)
    bad = _settled(cf, bad_stack)
    assert bad["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"executing the change set writing the ARN ended {bad['StackStatus']!r}")
    events = cf.describe_stack_events(StackName=bad_stack)["StackEvents"]
    # The role may finish or be cancelled alongside the failure; only these two are fixed.
    config_failed = [e for e in events if (e["LogicalResourceId"], e["ResourceStatus"]) == (
        "Signing", "CREATE_FAILED")]
    assert len(config_failed) == 1, f"the config logged {len(config_failed)} CREATE_FAILED events"
    worker = [e["ResourceStatus"] for e in events if e["LogicalResourceId"] == "Worker"]
    assert worker == [], f"the function bound to the failed config logged {worker!r}"
    _expect_not_found(_refused(lambda: lam.get_function(FunctionName=bad_fn)),
                      "Function not found: arn:", "-refused")
    _expect_not_found(
        _refused(lambda: lam.get_code_signing_config(CodeSigningConfigArn=written)),
        "The Lambda code signing configuration arn:",
        f":code-signing-config:{_WRITTEN_ID} can not be found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
