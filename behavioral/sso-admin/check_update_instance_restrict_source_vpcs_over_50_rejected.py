"""update-instance-restrict-source-vpcs-over-50-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-instance-restrict-source-vpcs-over-50-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]


def _refused(call):
    """The (code, message) AWS answers with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _vpc_arns(ctx, count):
    """``count`` distinct well-formed VPC ARNs in this account and Region."""
    return [f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/vpc-{n:017x}" for n in range(1, count + 1)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateInstance refuses 51 RestrictSourceVpcs entries by the list bound, while 50 entries pass
    that bound and the request is refused only because the named instance does not exist.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_NetworkConfigurationInfo.html
    """
    sso = ctx.client("sso-admin")
    # An instance id nobody owns: no network setting can be applied anywhere.
    absent = f"arn:aws:sso:::instance/ssoins-{uuid.uuid4().hex[:16]}"

    def update(count):
        return sso.update_instance(
            InstanceArn=absent,
            NetworkConfiguration={"VpceAccessRequired": True, "RestrictSourceVpcs": _vpc_arns(ctx, count)},
        )

    over = _refused(lambda: update(51))
    assert over == (
        "ValidationException",
        "Value of input 'networkConfiguration.restrictSourceVpcs' failed to satisfy constraint: "
        "Member must have length less than or equal to 50",
    ), f"51 RestrictSourceVpcs entries: {over!r}"

    at_limit = _refused(lambda: update(50))
    assert at_limit[0] == "AccessDeniedException", (
        f"50 RestrictSourceVpcs entries on an instance that does not exist: {at_limit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
