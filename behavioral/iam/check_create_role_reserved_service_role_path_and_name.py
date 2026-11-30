"""create-role-reserved-service-role-path-and-name."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-role-reserved-service-role-path-and-name"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_DELETION_S = 240.0

# CreateRole's answer per request: "OK", or (code, message template; {name} and {path} fill in).
_EXPECTED = {
    "ordinary": "OK",
    "reserved-path": ("InvalidInput",
                      "Paths beginning with '/aws-service-role' are reserved for AWS Service Linked Roles"),
    "reserved-name-prefix": ("InvalidInput",
                             "Role name prefix AWSServiceRoleFor can only be used for AWS Service Linked Roles"),
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateRole refuses the service-linked role path /aws-service-role/ and the AWSServiceRoleFor
    name prefix with InvalidInput, each worded, while an ordinary role created the same way is
    accepted and read back by GetRole.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/using-service-linked-roles.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    requests = {
        "ordinary": (ctx.unique_name("sim2real-behav-slrname-"), "/sim2real/"),
        "reserved-path": (ctx.unique_name("sim2real-behav-slrpath-"), "/aws-service-role/"),
        "reserved-name-prefix": (ctx.unique_name("AWSServiceRoleForSim2realBehav"), "/"),
    }
    observed: dict = {}
    for label, (name, path) in requests.items():
        time.sleep(_PACE_S)
        try:
            role = iam.create_role(
                RoleName=name,
                Path=path,
                AssumeRolePolicyDocument=trust,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["Role"]
        except ClientError as exc:
            err = exc.response.get("Error", {})
            observed[label] = (err.get("Code"), _plain(err.get("Message")))
            continue
        ctx.on_cleanup(_remove_role(ctx, iam, name))
        read = iam.get_role(RoleName=name)["Role"]
        observed[label] = (
            "OK"
            if (read["Arn"], read["Path"]) == (role["Arn"], path)
            else ("read-back", read["Path"])
        )

    want = {}
    for label, verdict in _EXPECTED.items():
        name, path = requests[label]
        want[label] = (
            verdict if verdict == "OK" else (verdict[0], verdict[1].format(name=name, path=path))
        )
    assert observed == want, (
        f"CreateRole on reserved forms: expected {want!r}, observed {observed!r}"
    )


def _remove_role(ctx, iam, name: str):
    """Delete a role; a failed delete raises.

    One IAM treats as service-linked goes through DeleteServiceLinkedRole, waited out by GetRole.
    """

    def undo() -> None:
        time.sleep(_PACE_S)
        try:
            iam.delete_role(RoleName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                return
            if code != "UnmodifiableEntity":
                raise
        time.sleep(_PACE_S)
        iam.delete_service_linked_role(RoleName=name)
        left = ctx.time_left()
        end = time.monotonic() + (
            _DELETION_S if left is None else max(1.0, min(_DELETION_S, left - 5.0))
        )
        while True:
            try:
                iam.get_role(RoleName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchEntity":
                    return
                raise
            if time.monotonic() >= end:
                raise AssertionError(
                    f"service-linked role deletion not finished within {_DELETION_S}s"
                )
            time.sleep(2)

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
