"""get-resource-policies-opsitem-arn-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policies-opsitem-arn-rejected"
GROUP = "resource-policies"
SERVICES = ["ssm"]

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The ClientError response ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetResourcePolicies answers for a parameter ARN but refuses an OpsItem ARN, a type that takes
    no resource policy, with ResourcePolicyInvalidParameterException naming ResourceArn.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetResourcePolicies.html
    """
    ssm = ctx.client("ssm")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert partition.startswith("aws"), f"caller ARN has an unexpected partition: {partition!r}"
    name = ctx.unique_name("sim2real-behav-rp-")

    ssm.put_parameter(Name=name, Value="plain-config-value", Type="String", Tier="Standard",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    param_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter/{name}"
    policies = ssm.get_resource_policies(ResourceArn=param_arn)["Policies"]
    assert policies == [], f"a parameter with no policy listed {policies!r}"

    # A made-up OpsItem id: the refusal is about the resource type, not the item.
    opsitem_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:opsitem/oi-{secrets.token_hex(6)}"
    resp = _refusal(lambda: ssm.get_resource_policies(ResourceArn=opsitem_arn))
    code = resp["Error"]["Code"]
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    message = resp["Error"].get("Message", "")
    # The stated reason leads the message; a backend suffix may follow it.
    reason = message.partition(" (")[0]
    got = (code, status, reason)
    want = ("ResourcePolicyInvalidParameterException", 400, "ResourceArn is invalid")
    assert got == want, f"an OpsItem ARN was refused with {got!r}, expected {want!r}"
    names = resp.get("ParameterNames")
    assert names == ["ResourceArn"], f"ParameterNames was {names!r}, expected ['ResourceArn']"

    again = ssm.get_resource_policies(ResourceArn=param_arn)["Policies"]
    assert again == [], f"the parameter's policies changed to {again!r} after the refused read"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
