"""associate-resolver-query-log-config-id-length-bound."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'associate-resolver-query-log-config-id-length-bound'
GROUP = 'validation'
SERVICES = ['route53resolver']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 64-character query logging configuration id passes validation and is looked up (not found),
    a 65-character one is refused before any lookup, and the VPC is left with no association.
    """
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    vpc_name = ctx.unique_name("sim2real-behav-r53r-qlc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.179.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": vpc_name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"

    at_max = "rslvr-rqlc-" + "5" * 53
    over_max = at_max + "5"
    assert len(at_max) == 64 and len(over_max) == 65

    code, message = _refusal(
        lambda: r53r.associate_resolver_query_log_config(
            ResolverQueryLogConfigId=at_max, ResourceId=vpc_id
        )
    )
    assert code == "ResourceNotFoundException", f"a 64-character id gave {code!r}: {message!r}"
    head, sep, tail = message.partition(' Trace Id: "')
    assert head == "[RSLVR-01601] The specified query logging configuration doesn't exist.", (
        f"a 64-character id gave message {message!r}"
    )
    assert sep and tail.endswith('"') and tail[:-1].strip(), (
        f"message {message!r} does not end with a quoted trace id"
    )

    got = _refusal(
        lambda: r53r.associate_resolver_query_log_config(
            ResolverQueryLogConfigId=over_max, ResourceId=vpc_id
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over_max}' at 'resolverQueryLogConfigId' "
        "failed to satisfy constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"a 65-character id gave {got!r}"

    listed = r53r.list_resolver_query_log_config_associations(
        Filters=[{"Name": "ResourceId", "Values": [vpc_id]}]
    )
    assert listed["ResolverQueryLogConfigAssociations"] == [], (
        f"the VPC holds associations after two refused calls: "
        f"{listed['ResolverQueryLogConfigAssociations']!r}"
    )
    assert listed["TotalFilteredCount"] == 0, (
        f"TotalFilteredCount is {listed['TotalFilteredCount']!r} for a VPC with no association"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
