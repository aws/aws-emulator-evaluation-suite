"""service-policy-reads-after-delete-are-empty-until-the-service-is-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'service-policy-reads-after-delete-are-empty-until-the-service-is-gone'
GROUP = 'service-policy-lifecycle'
SERVICES = ['vpc-lattice']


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60)))


def _settled(ctx, vl, service_id: str) -> None:
    """Wait for a new service to leave CREATE_IN_PROGRESS; it must end ACTIVE."""
    until = _deadline(ctx, 180.0)
    while True:
        status = vl.get_service(serviceIdentifier=service_id)["status"]
        if status == "ACTIVE":
            return
        assert status == "CREATE_IN_PROGRESS" and time.monotonic() < until, (
            f"the new service is in status {status!r}, expected it to reach ACTIVE"
        )
        time.sleep(2)


def _poll(ctx, read, done):
    """Call ``read()`` until ``done(answer)`` holds or a minute passes; return the last answer."""
    until = _deadline(ctx, 60.0)
    while True:
        answer = read()
        if done(answer) or time.monotonic() > until:
            return answer
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success fails, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """After DeleteAuthPolicy and DeleteResourcePolicy on a live service both reads answer with no
    policy; only once the service itself is deleted do they fail with ResourceNotFoundException.
    """
    vl = ctx.client("vpc-lattice")
    svc = vl.create_service(
        name=ctx.unique_name("sim2real-svcpol-"), authType="AWS_IAM", tags={"sim2real": CHECK}
    )
    sid, sarn = svc["id"], svc["arn"]
    ctx.on_cleanup(_teardown(lambda i=sid: vl.delete_service(serviceIdentifier=i),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"svc-[0-9a-z]{17}", sid), (
        f"CreateService answered id {sid!r}, expected svc- and 17 lowercase alphanumerics"
    )
    arn = f"arn:aws:vpc-lattice:{ctx.region}:{ctx.account}:service/{sid}"
    assert sarn == arn, f"CreateService answered ARN {sarn!r}, expected {arn!r}"
    _settled(ctx, vl, sid)

    principal = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    auth = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "vpc-lattice-svcs:Invoke",
        "Resource": f"{sarn}/*"}]})
    sharing = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal,
        "Action": "vpc-lattice:CreateServiceNetworkServiceAssociation", "Resource": sarn}]})

    put = vl.put_auth_policy(resourceIdentifier=sid, policy=auth)
    ctx.on_cleanup(_teardown(lambda i=sid: vl.delete_auth_policy(resourceIdentifier=i),
                             "ResourceNotFoundException"))
    assert put["state"] == "Active", (
        f"an auth policy on an AWS_IAM service answered state {put['state']!r}, expected Active"
    )
    vl.put_resource_policy(resourceArn=sarn, policy=sharing)
    ctx.on_cleanup(_teardown(lambda a=sarn: vl.delete_resource_policy(resourceArn=a),
                             "ResourceNotFoundException"))

    held_auth = _poll(ctx, lambda: vl.get_auth_policy(resourceIdentifier=sid),
                      lambda r: bool(r.get("policy")))
    held_sharing = _poll(ctx, lambda: vl.get_resource_policy(resourceArn=sarn),
                         lambda r: bool(r.get("policy")))
    assert json.loads(held_auth.get("policy") or "{}") == json.loads(auth), (
        f"GetAuthPolicy reads {held_auth.get('policy')!r}, expected the document put"
    )
    assert json.loads(held_sharing.get("policy") or "{}") == json.loads(sharing), (
        f"GetResourcePolicy reads {held_sharing.get('policy')!r}, expected the document put"
    )

    vl.delete_auth_policy(resourceIdentifier=sid)
    vl.delete_resource_policy(resourceArn=sarn)

    cleared_auth = _poll(ctx, lambda: vl.get_auth_policy(resourceIdentifier=sid),
                         lambda r: r.get("policy") is None)
    cleared_sharing = _poll(ctx, lambda: vl.get_resource_policy(resourceArn=sarn),
                            lambda r: r.get("policy") is None)
    assert cleared_auth.get("policy") is None, (
        f"GetAuthPolicy on the live service after the delete reads {cleared_auth.get('policy')!r}"
    )
    assert cleared_sharing.get("policy") is None, (
        f"GetResourcePolicy on the live service after the delete reads "
        f"{cleared_sharing.get('policy')!r}"
    )
    still = vl.get_service(serviceIdentifier=sid)
    assert (still["status"], still["authType"]) == ("ACTIVE", "AWS_IAM"), (
        f"the service reads status {still['status']!r} authType {still['authType']!r} after its "
        f"policies were deleted"
    )

    vl.delete_service(serviceIdentifier=sid)
    gone = _poll(ctx, lambda: _probe(vl, sid), lambda r: r[0] == "ResourceNotFoundException")
    assert gone[0] == "ResourceNotFoundException", (
        f"GetService on the deleted service still answers {gone!r}"
    )

    expected = ("ResourceNotFoundException", f"Service {sid} cannot be found.")
    auth_read = _refusal(lambda: vl.get_auth_policy(resourceIdentifier=sid))
    assert auth_read == expected, (
        f"GetAuthPolicy on the deleted service raised {auth_read!r}, expected {expected!r}"
    )
    sharing_read = _refusal(lambda: vl.get_resource_policy(resourceArn=sarn))
    assert sharing_read == expected, (
        f"GetResourcePolicy on the deleted service raised {sharing_read!r}, expected {expected!r}"
    )


def _probe(vl, sid: str) -> tuple[str, str]:
    """GetService's refusal as (code, message), or ("", status) while the service still reads."""
    try:
        return "", vl.get_service(serviceIdentifier=sid)["status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
