"""decrypt-method-with-other-encryption-context-rejected-matching-context-opens."""
from __future__ import annotations

import base64
import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "decrypt-method-with-other-encryption-context-rejected-matching-context-opens"
GROUP = "encryption-context"
SERVICES = ["apigateway", "kms"]

_STAGE = "vault"
_SECRET = "ledger entry 7741"
_JSON = "application/json"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion that tolerates only a key already pending deletion.

    Its invalid-state refusal counts as done only for a key DescribeKey reads as pending
    deletion; any other state, or a failed read, raises the refusal.
    """
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc from None
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _remove_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off (bounded) while the account's delete rate refuses it."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 20))


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _signed(ctx, url: str, payload: dict, purpose: str) -> tuple[int, dict]:
    """(status, JSON body) of one SigV4-signed POST carrying ``purpose`` in X-Purpose."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    data = json.dumps(payload).encode()
    req = AWSRequest(method="POST", url=url, data=data,
                     headers={"Content-Type": _JSON, "X-Purpose": purpose})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=data, headers=dict(req.headers), timeout=30,
                         verify=ctx.http_verify)
    status, raw = resp.status_code, resp.content
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, {"unparsed": raw[:300].decode(errors="replace")}


def _signed_until_ok(ctx, url: str, payload: dict, purpose: str) -> dict:
    """POST until 200 while the new stage and the role's permissions settle; at most 10 tries."""
    last: tuple[int, dict] = (0, {})
    for attempt in range(10):
        last = _signed(ctx, url, payload, purpose)
        if last[0] == 200:
            return last[1]
        time.sleep(min(2 * 1.6**attempt, 15))
    raise AssertionError(f"the stage never served {url.rsplit('/', 1)[-1]}: {last!r}")


def _kms_method(apigw, api_id: str, parent: str, part: str, action: str, template: dict,
                role_arn: str, region: str) -> None:
    """POST /<part> integrated with KMS ``action``; a 4xx from KMS maps to a 400 method answer."""
    res = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                     authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", uri=f"arn:aws:apigateway:{region}:kms:action/{action}",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'",
            # KMS selects the operation from X-Amz-Target, which the action URI does not set.
            "integration.request.header.X-Amz-Target": f"'TrentService.{action}'",
        },
        requestTemplates={_JSON: json.dumps(template)}, passthroughBehavior="NEVER",
    )
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                  statusCode=status)
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                       statusCode=status, **extra)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST method fronting KMS Decrypt opens a ciphertext only under the encryption context it
    was sealed with: another context is refused with InvalidCiphertextException and no plaintext.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-request-basic-setup.html
    """
    apigw = ctx.client("apigateway")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ctx-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once the API that uses the key is gone.
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))

    role = ctx.unique_name("sim2real-xsvc-ctx-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="seal-and-open",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["kms:Encrypt", "kms:Decrypt"], "Resource": key_arn}]}),
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ctx-api-"), tags={"sim2real": CHECK},
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    context = {"purpose": "$input.params('X-Purpose')"}
    _kms_method(apigw, api_id, root, "seal", "Encrypt", {
        "KeyId": key_arn, "Plaintext": "$util.base64Encode($input.path('$.text'))",
        "EncryptionContext": context}, role_arn, ctx.region)
    _kms_method(apigw, api_id, root, "open", "Decrypt", {
        "CiphertextBlob": "$input.path('$.blob')", "EncryptionContext": context},
        role_arn, ctx.region)
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    sealed = _signed_until_ok(ctx, f"{base}/seal", {"text": _SECRET}, "payroll")
    assert sealed.get("KeyId") == key_arn, f"Encrypt named key {sealed.get('KeyId')!r}"
    blob = sealed["CiphertextBlob"]

    # The matching context opens the ciphertext and returns the original text.
    opened = _signed_until_ok(ctx, f"{base}/open", {"blob": blob}, "payroll")
    assert base64.b64decode(opened["Plaintext"]).decode() == _SECRET, (
        f"Decrypt under the sealing context returned {opened!r}"
    )
    assert opened.get("KeyId") == key_arn, f"Decrypt named key {opened.get('KeyId')!r}"

    # A different context, one character apart, is refused and no plaintext comes back.
    status, refused = _signed(ctx, f"{base}/open", {"blob": blob}, "Payroll")
    assert (status, refused) == (400, {"__type": "InvalidCiphertextException"}), (
        f"Decrypt under another context answered {status} {refused!r}"
    )

    # KMS itself agrees: the sealed blob opens under the matching context alone.
    raw = base64.b64decode(blob)
    direct = kms.decrypt(CiphertextBlob=raw, EncryptionContext={"purpose": "payroll"})
    assert direct["Plaintext"] == _SECRET.encode(), "KMS Decrypt with the sealing context differs"
    got = _error(lambda: kms.decrypt(CiphertextBlob=raw, EncryptionContext={"purpose": "Payroll"}))
    assert got == ("InvalidCiphertextException", ""), f"KMS Decrypt under another context: {got!r}"

    # The identical method call with the sealing context still opens after the refusal.
    again = _signed_until_ok(ctx, f"{base}/open", {"blob": blob}, "payroll")
    assert base64.b64decode(again["Plaintext"]).decode() == _SECRET, (
        f"the repeated matching-context Decrypt returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
