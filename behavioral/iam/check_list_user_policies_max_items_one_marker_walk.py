"""list-user-policies-max-items-one-marker-walk."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-policies-max-items-one-marker-walk"
GROUP = "pagination"
SERVICES = ["iam"]

_USER_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:user/.+$")


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _doc(action: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": action, "Resource": "*"}],
    })


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListUserPolicies at MaxItems=1 over a user with two inline policies pages one name at a
    time through Marker, ends on a page without one, and names each policy exactly once.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-upolpg-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=user)))
    assert _USER_ARN.match(created["Arn"]), f"CreateUser returned an Arn of unexpected shape: {created['Arn']!r}"

    wanted = {"deny-sqs-purge": "sqs:PurgeQueue", "deny-sns-delete": "sns:DeleteTopic"}
    for policy, action in wanted.items():
        iam.put_user_policy(UserName=user, PolicyName=policy, PolicyDocument=_doc(action))
        ctx.on_cleanup(_gone_ok(lambda p=policy: iam.delete_user_policy(UserName=user, PolicyName=p)))

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        names = set(iam.list_user_policies(UserName=user)["PolicyNames"])
        if names == set(wanted):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged ListUserPolicies never showed {sorted(wanted)}; last {sorted(names)}")
        time.sleep(1)

    first = iam.list_user_policies(UserName=user, MaxItems=1)
    assert len(first["PolicyNames"]) == 1, f"a truncated MaxItems=1 page returned {first['PolicyNames']!r}"
    assert first["IsTruncated"] is True, f"first page over two policies was not truncated: {first!r}"
    assert first.get("Marker"), f"a truncated first page carried no Marker: {first!r}"

    listed = list(first["PolicyNames"])
    marker = first["Marker"]
    pages = 1
    while True:
        page = iam.list_user_policies(UserName=user, MaxItems=1, Marker=marker)
        pages += 1
        held = len(page["PolicyNames"])
        if page["IsTruncated"]:
            assert held == 1, f"truncated page {pages} held {page['PolicyNames']!r} at MaxItems=1"
        else:
            assert held <= 1, f"last page {pages} held {page['PolicyNames']!r} at MaxItems=1"
        listed.extend(page["PolicyNames"])
        if not page["IsTruncated"]:
            assert "Marker" not in page, f"the last page still carried a Marker: {page!r}"
            break
        assert page.get("Marker"), f"truncated page {pages} carried no Marker: {page!r}"
        marker = page["Marker"]
        assert pages < 6, f"two policies at MaxItems=1 still truncated after {pages} pages: {listed!r}"

    assert len(listed) == len(set(listed)), f"a policy name appeared on more than one page: {listed!r}"
    assert set(listed) == set(wanted), f"the pages together named {sorted(listed)}, expected {sorted(wanted)}"

    for policy, action in wanted.items():
        stored = iam.get_user_policy(UserName=user, PolicyName=policy)["PolicyDocument"]
        stored = json.loads(stored) if isinstance(stored, str) else stored
        got = stored["Statement"][0]["Action"]
        assert got == action, f"policy {policy!r} read back Action {got!r}, expected {action!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
