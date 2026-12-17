"""put-resource-policy-non-default-policy-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-non-default-policy-name-rejected"
GROUP = "resource-policy"
SERVICES = ["secretsmanager"]

_OTHER_NAME = "secondary"
_PUT_REFUSAL = ("InvalidParameterException", "Resource policy name is not valid for PutResourcePolicy.")
_GET_REFUSAL = (
    "ResourceNotFoundException",
    f"Secrets Manager can't find the specified policy for PolicyName: {_OTHER_NAME}",
)


def _purge(sm, arn):
    """Delete the secret without a recovery window; ResourceNotFoundException means it is gone."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _code_and_message(call):
    """The refusal ``call`` raises as ``(code, message)``; if it succeeds, the check fails."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _listed(sm, arn):
    return [p["PolicyName"] for p in sm.list_resource_policies(SecretId=arn)["ResourcePolicies"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy refuses any PolicyName but default and attaches nothing under it, while
    the identical document put as default attaches and lists.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutResourcePolicy.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smrp-pname-")
    arn = sm.create_secret(
        Name=name, SecretString="policy-name-target",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_purge(sm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), ("CreateSecret answered an ARN not shaped "
        "arn:<partition>:secretsmanager:<region>:<account>:secret:<name>-<6 alphanumerics>")
    document = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountDescribe",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": "secretsmanager:DescribeSecret",
            "Resource": "*",
        }],
    })

    got = _code_and_message(lambda: sm.put_resource_policy(
        SecretId=arn, ResourcePolicy=document, PolicyName=_OTHER_NAME))
    assert got == _PUT_REFUSAL, f"PutResourcePolicy({_OTHER_NAME!r}) answered {got!r}"

    left = _listed(sm, arn)
    assert left == [], f"the refused put left policies {left!r}"
    missing = _code_and_message(lambda: sm.get_resource_policy(SecretId=arn, PolicyName=_OTHER_NAME))
    assert missing == _GET_REFUSAL, f"GetResourcePolicy({_OTHER_NAME!r}) answered {missing!r}"

    # The legal neighbour: the same document under the one writable name.
    put = sm.put_resource_policy(SecretId=arn, ResourcePolicy=document, PolicyName="default")
    assert (put["ARN"], put["Name"], put["PolicyName"]) == (arn, name, "default"), (
        f"the default put answered PolicyName {put.get('PolicyName')!r}, "
        f"Name {'matching' if put.get('Name') == name else 'not matching'} the secret and "
        f"ARN {'matching' if put.get('ARN') == arn else 'not matching'} the secret"
    )
    deadline = time.monotonic() + 60
    while True:
        names = _listed(sm, arn)
        if names == ["default"]:
            break
        assert time.monotonic() < deadline, f"after the default put the secret lists {names!r}"
        time.sleep(2)
    served = json.loads(sm.get_resource_policy(SecretId=arn, PolicyName="default")["ResourcePolicy"])
    assert served == json.loads(document), f"the default policy serves {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
