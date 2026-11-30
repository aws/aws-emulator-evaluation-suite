"""guest-session-scope-down-policies-limit-the-unauthenticated-role."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guest-session-scope-down-policies-limit-the-unauthenticated-role"
GROUP = "overly-permissive"
SERVICES = ["cognito-identity", "kms", "s3"]

COGNITO = "cognito-identity.amazonaws.com"
_TAG = {"sim2real": "guest-session-scope-down"}
_PACE_S = 2
_STREAK = 3
_REPEATS = 3
_PROPAGATION = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_SESSION = "CognitoIdentityCredentials"
_PROBES = ("s3:GetObject", "kms:Encrypt", "iam:GetRole")

# Every probe names a resource that does not exist, so no call can reach data or a key. S3 and KMS
# answer such a call not found before any policy is read; IAM reads the policies first, so its
# answer shows the scope-down. The enhanced flow's two session policies are the inline one (s3:*
# among other services, no iam or kms) and AmazonCognitoUnAuthedIdentitiesSessionPolicy
# (kms:Encrypt among a KMS subset); iam:GetRole is in neither. The basic flow passes no session
# policy.
#   (probe, flow): "not-found" or "session" (no session policy allows it)
_EXPECTED = {
    ("s3:GetObject", "enhanced"): "not-found",
    ("kms:Encrypt", "enhanced"): "not-found",
    ("iam:GetRole", "enhanced"): "session",
    ("s3:GetObject", "basic"): "not-found",
    ("kms:Encrypt", "basic"): "not-found",
    ("iam:GetRole", "basic"): "not-found",
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A guest identity's enhanced-flow session is the unauthenticated role narrowed by Cognito's
    scope-down session policies: iam:GetRole, which the role allows and neither policy lists, is
    refused as a session-policy denial, while a basic-flow session of the same role is not narrowed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    # Resources the role names and that are never created: a bucket, a key and a role of no one.
    bucket = ctx.unique_name("sim2real-behav-guest-absent-").lower()[:63]
    absent_role = ctx.unique_name("sim2real-behav-guest-absent-")[:64]
    object_arn = f"arn:aws:s3:::{bucket}/guest/payload.txt"
    key_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"

    time.sleep(_PACE_S)  # pacing between mutating calls
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_behav_guest_scope_").replace("-", "_")[:128],
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags=_TAG,
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-behav-guest-scope-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": COGNITO},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringEquals": {f"{COGNITO}:aud": pool_id},
            "ForAnyValue:StringLike": {f"{COGNITO}:amr": "unauthenticated"},
        },
    }]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": object_arn},
        {"Effect": "Allow", "Action": "kms:Encrypt", "Resource": key_arn},
        {"Effect": "Allow", "Action": "iam:GetRole",
         "Resource": f"arn:aws:iam::{ctx.account}:role/{absent_role}"},
    ]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_role_policy(RoleName=role_name, PolicyName="guest-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="guest-access"),
                             "NoSuchEntity"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    _set_roles(ctx, ci, pool_id, role_arn)

    time.sleep(_PACE_S)  # pacing between mutating calls
    identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identities(IdentityIdsToDelete=[identity_id]),
                             "ResourceNotFoundException"))

    # Basic flow: the application's own AssumeRoleWithWebIdentity, with no session policy. Its
    # three probes answered not found in a row are the barrier for the role's identity policy.
    token = ci.get_open_id_token(IdentityId=identity_id)["Token"]
    basic = _poll(ctx, lambda: _web_identity(sts, role_arn, token), lambda c: c is not None,
                  "the unauthenticated role assumable through the basic flow")
    basic_clients = _clients(ctx, basic)
    streak = {"n": 0}
    last = {}

    def all_authorized():
        last.update({p: _probe(ctx, basic_clients, p, bucket, key_arn, absent_role) for p in _PROBES})
        ok = all(not _refused(v) for v in last.values())
        streak["n"] = streak["n"] + 1 if ok else 0
        return streak["n"]

    # A new role's policy can take minutes to reach every service.
    try:
        _poll(ctx, all_authorized, lambda n: n >= _STREAK, "the role's identity policy in effect", cap_s=300.0)
    except AssertionError as exc:
        refused = {p: v for p, v in last.items() if _refused(v)}
        raise AssertionError(f"{exc}; still refused: {refused!r}".replace(ctx.account, "<account>")) from exc

    # Enhanced flow: GetCredentialsForIdentity, which adds the two scope-down session policies.
    enhanced = ci.get_credentials_for_identity(IdentityId=identity_id)["Credentials"]
    enhanced_clients = _clients(ctx, {
        "aws_access_key_id": enhanced["AccessKeyId"],
        "aws_secret_access_key": enhanced["SecretKey"],
        "aws_session_token": enhanced["SessionToken"],
    })

    observed = {}
    for flow, clients in (("enhanced", enhanced_clients), ("basic", basic_clients)):
        for probe in _PROBES:
            seen = {_probe(ctx, clients, probe, bucket, key_arn, absent_role) for _ in range(_REPEATS)}
            observed[(probe, flow)] = seen.pop() if len(seen) == 1 else ("UNSTABLE", sorted(map(str, seen)))

    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    wrong = []
    for (probe, flow), verdict in _EXPECTED.items():
        if verdict == "not-found":
            want = _not_found(probe, key_arn, absent_role)
        else:
            want = _session_denied(probe, session_arn, absent_role)
        if observed[(probe, flow)] != want:
            wrong.append(f"{probe} in the {flow} flow: got {observed[(probe, flow)]!r}")
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    assert not wrong, "; ".join(wrong).replace(ctx.account, "<account>")


def _refused(outcome) -> bool:
    return outcome[0] in ("AccessDenied", "AccessDeniedException")


def _not_found(probe, key_arn, absent_role):
    """How S3, KMS and IAM answer a call on a bucket, key or role that does not exist."""
    if probe == "s3:GetObject":
        return ("NoSuchBucket", "The specified bucket does not exist")
    if probe == "iam:GetRole":
        return ("NoSuchEntity", f"The role with name {absent_role} cannot be found.")
    return ("NotFoundException", f"Key '{key_arn}' does not exist")


def _session_denied(probe, session_arn, absent_role):
    """IAM's refusal of an action that no session policy allows."""
    return ("AccessDenied", f"User: {session_arn} is not authorized to perform: {probe} on resource: "
            f"role {absent_role} because no session policy allows the {probe} action")


def _probe(ctx, clients, probe, bucket, key_arn, absent_role):
    """(code, message) of one probe (each names an absent resource, so none succeeds); credential
    propagation codes are retried within a bound."""
    calls = {
        "s3:GetObject": lambda: clients["s3"].get_object(Bucket=bucket, Key="guest/payload.txt"),
        "kms:Encrypt": lambda: clients["kms"].encrypt(KeyId=key_arn, Plaintext=b"x"),
        "iam:GetRole": lambda: clients["iam"].get_role(RoleName=absent_role),
    }
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        try:
            calls[probe]()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _PROPAGATION and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))
        return "OK", None


def _clients(ctx, creds):
    cfg = Config(retries={"max_attempts": 2})
    return {svc: ctx.client(svc, creds=creds, config=cfg) for svc in ("s3", "kms", "iam")}


def _web_identity(sts, role_arn, token):
    """The basic-flow session's credentials, or None while the new role's trust propagates."""
    try:
        c = sts.assume_role_with_web_identity(RoleArn=role_arn, RoleSessionName=_SESSION,
                                              WebIdentityToken=token)["Credentials"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("AccessDenied", "InvalidIdentityToken"):
            return None
        raise
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _set_roles(ctx, ci, pool_id, role_arn):
    """SetIdentityPoolRoles, retrying only the rejection a just-created role gets while it propagates."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        try:
            ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"unauthenticated": role_arn})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or time.monotonic() >= deadline:
                raise
            time.sleep(_PACE_S)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, description, cap_s=180.0):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            left = ctx.time_left()
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not reached within {cap_s}s; last observation {last!r}")
        time.sleep(2)
        last = probe()
    return last


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
