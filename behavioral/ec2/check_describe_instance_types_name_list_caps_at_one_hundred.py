"""describe-instance-types-name-list-caps-at-one-hundred."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-instance-types-name-list-caps-at-one-hundred'
GROUP = 'request-limits'
SERVICES = ['ec2']

_CAP = 100


def _error(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _offered_names(ec2, wanted: int) -> list[str]:
    """At least ``wanted`` instance type names the Region offers, read from the service itself."""
    names: set[str] = set()
    for page in ec2.get_paginator("describe_instance_types").paginate(
        PaginationConfig={"PageSize": _CAP}
    ):
        names.update(t["InstanceType"] for t in page["InstanceTypes"])
        if len(names) >= wanted:
            break
    return sorted(names)[:wanted]


def _described(ec2, names: list[str]) -> set[str]:
    pages = ec2.get_paginator("describe_instance_types").paginate(InstanceTypes=names)
    return {t["InstanceType"] for page in pages for t in page["InstanceTypes"]}


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceTypes answers for exactly the one hundred offered types it is named, and
    refuses a request naming one hundred and one, so a caller must batch its lookups.
    """
    ec2 = ctx.client("ec2")
    names = _offered_names(ec2, _CAP + 1)
    assert len(names) == _CAP + 1, (
        f"the Region listed {len(names)} instance types, fewer than the {_CAP + 1} needed"
    )

    at_cap = names[:_CAP]
    got = _described(ec2, at_cap)
    assert got == set(at_cap), (
        f"naming {_CAP} offered types returned {len(got)}; "
        f"missing {sorted(set(at_cap) - got)!r}, extra {sorted(got - set(at_cap))!r}"
    )

    code, message = _error(lambda: ec2.describe_instance_types(InstanceTypes=names))
    assert code == "InvalidParameterValue", f"naming {_CAP + 1} types was refused with {code!r}"
    expected = f"List length for parameter InstanceTypes cannot exceed {_CAP} items."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
