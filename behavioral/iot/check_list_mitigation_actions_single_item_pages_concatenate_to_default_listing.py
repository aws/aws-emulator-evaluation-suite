"""list-mitigation-actions-single-item-pages-concatenate-to-default-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mitigation-actions-single-item-pages-concatenate-to-default-listing"
GROUP = "pagination"
SERVICES = ["iot"]

_ACTION_TYPE = "UPDATE_DEVICE_CERTIFICATE"
_MAX_PAGES = 60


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


def _make_role(ctx, iam) -> str:
    """A role IoT may assume, allowed only to deactivate certificates."""
    name = ctx.unique_name("sim2real-mitpage-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:UpdateCertificate", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deactivate", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deactivate"), "NoSuchEntity")
    )
    return arn


def _create_action(iot, name: str, role_arn: str) -> str:
    """Create the action, retrying a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return iot.create_mitigation_action(
                actionName=name,
                roleArn=role_arn,
                actionParams={"updateDeviceCertificateParams": {"action": "DEACTIVATE"}},
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["actionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _walk(iot, page_size: int | None) -> list[list[tuple[str, str]]]:
    """Every page of the filtered listing as (name, arn) pairs, following nextToken to the end."""
    pages: list[list[tuple[str, str]]] = []
    kwargs: dict = {"actionType": _ACTION_TYPE}
    if page_size is not None:
        kwargs["maxResults"] = page_size
    while True:
        page = iot.list_mitigation_actions(**kwargs)
        pages.append([(a["actionName"], a["actionArn"]) for a in page.get("actionIdentifiers", [])])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) < _MAX_PAGES, f"the listing was still paging after {_MAX_PAGES} pages"
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListMitigationActions read one item per page returns, across its pages, each created action exactly
    once with the same ARN as the default-sized listing, and no page holds more than one item.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListMitigationActions.html
    """
    iot = ctx.client("iot")
    role_arn = _make_role(ctx, ctx.client("iam"))

    own: dict[str, str] = {}
    for suffix in ("a", "b", "c"):
        name = ctx.unique_name(f"sim2real-mitpage-{suffix}-")[:128]
        own[name] = _create_action(iot, name, role_arn)
        ctx.on_cleanup(
            _teardown(lambda n=name: iot.delete_mitigation_action(actionName=n), "ResourceNotFoundException")
        )

    deadline = time.monotonic() + 60
    while True:
        default_items = [item for page in _walk(iot, None) for item in page]
        default_own = {n: a for n, a in default_items if n in own}
        if default_own == own:
            break
        assert time.monotonic() < deadline, (
            f"the default listing showed {len(default_own)} of the {len(own)} created actions"
        )
        time.sleep(2)

    paged = _walk(iot, 1)
    oversized = [len(p) for p in paged if len(p) > 1]
    assert not oversized, f"pages read with maxResults=1 held {oversized!r} items"
    paged_items = [item for page in paged for item in page]
    paged_names = [n for n, _ in paged_items]
    repeated = sorted({n for n in paged_names if paged_names.count(n) > 1 and n in own})
    assert not repeated, f"{len(repeated)} created action(s) appeared on more than one page"
    paged_own = {n: a for n, a in paged_items if n in own}
    assert paged_own == own, (
        f"the single-item pages held {len(paged_own)} of the {len(own)} created actions"
    )
    assert paged_own == default_own, "an action's ARN differed between the paged and the default listing"
    assert len([p for p in paged if p]) >= len(own), (
        f"{len(own)} actions came back on only {len([p for p in paged if p])} non-empty pages"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
