"""deploy-lambda-codesigningconfig-template-written-id-rejected-twin-getatt-reports-minted-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-codesigningconfig-template-written-id-rejected-twin-getatt-reports-minted-id"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# A well-formed id no code signing configuration was ever given.
_CLAIMED_ID = "csc-0a0a0a0a0a0a0a0a0"


def _quiet_stack(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end state raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _quiet_stack(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _launch(ctx, cf, name: str, body: str) -> dict:
    """CreateStack with its delete registered at once; the stack after it settles."""
    stack_id = cf.create_stack(StackName=name, TemplateBody=body,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    return _quiet_stack(cf, stack_id)


def _code_and_text(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; returning normally fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _assert_missing(got: tuple, tail: str) -> None:
    """``got`` is Lambda's not-found refusal for a config ARN whose message ends in ``tail``."""
    head = "The Lambda code signing configuration arn:"
    code, message = got
    assert (code == "ResourceNotFoundException" and message.startswith(head)
            and message.endswith(tail)), (
        f"refused with {code!r}; message opens with {head!r}: {message.startswith(head)!r}, "
        f"closes with {tail!r}: {message.endswith(tail)!r}")


def _configs_described(lam, note: str) -> list:
    """ARNs of every code signing configuration in the Region whose Description is ``note``."""
    return [c["CodeSigningConfigArn"]
            for page in lam.get_paginator("list_code_signing_configs").paginate()
            for c in page["CodeSigningConfigs"] if c.get("Description") == note]


def _body(publisher: str, note: str, claim_id: bool) -> str:
    """One CodeSigningConfig; ``claim_id`` also writes its read-only CodeSigningConfigId."""
    props = {
        "Description": note,
        "AllowedPublishers": {"SigningProfileVersionArns": [publisher]},
        "CodeSigningPolicies": {"UntrustedArtifactOnDeployment": "Warn"},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if claim_id:
        props["CodeSigningConfigId"] = _CLAIMED_ID
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Policy": {"Type": "AWS::Lambda::CodeSigningConfig", "Properties": props}},
        "Outputs": {
            "MintedId": {"Value": {"Fn::GetAtt": ["Policy", "CodeSigningConfigId"]}},
            "MintedArn": {"Value": {"Fn::GetAtt": ["Policy", "CodeSigningConfigArn"]}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """CodeSigningConfigId is read-only: a template that writes one fails to create and rolls
    back with no config left, while its twin without it deploys and GetAtt gives Lambda's id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-codesigningconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    tag = ctx.unique_name("sim2real-xsvc-cscid-")
    publisher = (f"arn:{partition}:signer:{ctx.region}:{ctx.account}:/signing-profiles/"
                 f"{tag.replace('-', '')[:60]}/abcde12345")
    prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:code-signing-config:"

    # the twin: no CodeSigningConfigId in the template
    twin_note = f"{tag} twin"
    twin = _launch(ctx, cf, f"{tag}-ok", _body(publisher, twin_note, False))
    assert twin["StackStatus"] == "CREATE_COMPLETE", f"the twin ended {twin['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in twin.get("Outputs", [])}
    minted_id, minted_arn = out["MintedId"], out["MintedArn"]
    assert minted_arn == f"{prefix}{minted_id}", (
        f"GetAtt CodeSigningConfigArn is not the code-signing-config ARN of GetAtt "
        f"CodeSigningConfigId {minted_id!r}")
    read = lam.get_code_signing_config(CodeSigningConfigArn=minted_arn)["CodeSigningConfig"]
    seen = (read["CodeSigningConfigId"], read["Description"],
            read["AllowedPublishers"]["SigningProfileVersionArns"] == [publisher])
    assert seen == (minted_id, twin_note, True), (
        f"Lambda reads the twin's config as id {read['CodeSigningConfigId']!r}, description "
        f"{read['Description']!r}; publisher kept: {seen[2]!r}")

    # break one thing: the template writes the read-only id
    claim_note = f"{tag} claim"
    claim = _launch(ctx, cf, f"{tag}-claim", _body(publisher, claim_note, True))
    assert claim["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a template writing CodeSigningConfigId ended {claim['StackStatus']!r}")
    failed = sorted((e["LogicalResourceId"], e["ResourceType"])
                    for e in cf.describe_stack_events(StackName=claim["StackId"])["StackEvents"]
                    if e["ResourceStatus"] == "CREATE_FAILED")
    want_failed = [("Policy", "AWS::Lambda::CodeSigningConfig")]
    assert failed == want_failed, f"CREATE_FAILED events {failed!r}, expected {want_failed!r}"
    left = _configs_described(lam, claim_note)
    assert left == [], f"the rolled-back stack left {len(left)} code signing config(s)"
    claimed_arn = f"{prefix}{_CLAIMED_ID}"
    _assert_missing(
        _code_and_text(lambda: lam.get_code_signing_config(CodeSigningConfigArn=claimed_arn)),
        f":code-signing-config:{_CLAIMED_ID} can not be found.")

    _remove_stack(cf, twin["StackId"])
    _assert_missing(
        _code_and_text(lambda: lam.get_code_signing_config(CodeSigningConfigArn=minted_arn)),
        " can not be found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
