"""list-group-policies-unissued-marker-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-group-policies-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGroupPolicies refuses a Marker it never issued, while the Marker it did issue for the
    same group resumes the listing at the second inline policy.
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-gpmark-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))

    names = []
    for label, action in (("alpha", "sns:ListTopics"), ("bravo", "sqs:ListQueues")):
        name = f"{label}-reader"
        iam.put_group_policy(
            GroupName=group, PolicyName=name,
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
            }),
        )
        ctx.on_cleanup(_teardown(
            lambda g=group, n=name: iam.delete_group_policy(GroupName=g, PolicyName=n),
            "NoSuchEntity",
        ))
        names.append(name)

    first = iam.list_group_policies(GroupName=group, MaxItems=1)
    assert first.get("IsTruncated") is True and first.get("Marker"), (
        f"a MaxItems=1 listing of two inline policies was not truncated with a Marker: {first!r}"
    )
    issued = first["Marker"]

    forged = base64.b64encode(f"{group}/{names[0]}".encode()).decode()
    assert forged != issued, "the made-up Marker coincides with the issued one"
    got = _refusal(lambda: iam.list_group_policies(GroupName=group, MaxItems=1, Marker=forged))
    assert got == ("ValidationError", "Invalid Marker."), (
        f"a Marker the listing never issued answered {got!r}"
    )

    rest = iam.list_group_policies(GroupName=group, MaxItems=1, Marker=issued)
    seen = first["PolicyNames"] + rest["PolicyNames"]
    assert sorted(seen) == sorted(names) and len(seen) == 2, (
        f"the issued Marker resumed to {rest['PolicyNames']!r} after {first['PolicyNames']!r}; "
        f"expected the two policies {names!r} once each"
    )
    assert rest.get("IsTruncated") is False, (
        f"the second of two pages reports IsTruncated {rest.get('IsTruncated')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
