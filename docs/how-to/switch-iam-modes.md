---
title: Switch IAM modes
description: Change pogi between off, soft and strict IAM, attach a recorded policy, and do both on every cloud.
---

# Switch IAM modes

pogi can check every call against IAM (the rules for who may call what), or only record calls so it can write the policy for you. Pick the mode that fits.

## The modes

| Mode | What happens |
|---|---|
| `off` | Every call is allowed. This is the default. pogi still records calls, so you can generate a policy. |
| `soft` | Every call is allowed. Calls that strict mode would deny are flagged in the IAM page and in Activity. |
| `strict` | Calls without an allowing policy fail with `AccessDenied`, with AWS's own error message. |

pogi always allows calls made with the default `test` credentials, and never records them. An account's root (its 12-digit key) can do everything its organization's service control policies allow. A call signed with an IAM user's access key, or by an assumed role, is checked in full. A Lambda function acts as its execution role, so a missing permission shows up locally. `iam:SimulatePrincipalPolicy` uses the same checker.

## Set the mode when pogi starts

Use a flag, an environment variable or `pogi.yaml`:

```bash tab="Flag"
pogi start --iam soft
```

```bash tab="Environment variable"
POGI_IAM=soft pogi start
```

```yaml tab="pogi.yaml"
iam:
  mode: soft
```

Flags beat environment variables, which beat the file.

## Change the mode while pogi runs

Use the **Default for all accounts** switch on the console's IAM page (an account can have its own mode on the Accounts page), or post to the console:

```bash
curl -X POST -d mode=strict http://localhost:7644/_pogi/iam/mode
```

The values are `off`, `soft` and `strict`. The response is a `303` redirect to the IAM page, with no body. Any other value, such as `bogus`, also redirects there, with the error `unknown mode "bogus"`, and the mode stays as it was.

To read the current mode, run `pogi status`. The mode ends its first line:

```bash
pogi status | head -1
```

```text title="Output"
pogi 0.3.0 at http://localhost:7644 · up 2m37s · region us-east-1 · persistence false · iam soft
```

The mode applies to all three clouds.

## Get the policy pogi recorded

**AWS:**

```bash
curl "http://localhost:7644/_pogi/iam/policy?principal=arn:aws:iam::000000000000:user/dev"
```

Add `&fmt=tf` for Terraform. If nothing is recorded for that principal, the response is `404` with `nothing recorded for <principal>`.

**Google Cloud:** `principal` is a member such as `serviceAccount:<service-account-email>`. The response is a `gcloud` command that adds the role bindings:

```bash
curl "http://localhost:7644/_pogi/iam/gcp/snippet?principal=serviceAccount:<service-account-email>"
```

**Azure:** open the **Record and generate** tab of the IAM page, on Azure. It shows a least-privilege custom role as JSON, or as Azure CLI commands. The download is at `/_pogi/iam/azure/policy`.

## Attach the policy

1. Open the **Record and generate** tab of the IAM page and choose **Attach**.
2. pogi shows what the new version adds. Confirm.

![The attach step: the policy name, the new version and the three actions it adds.](../images/i3-attach.jpg)

On AWS, pogi creates a customer-managed policy named `pogi-<name>` and keeps its older versions. The new version allows everything recorded and keeps what the old version allowed. The same step as a form post:

```bash
curl -X POST --data-urlencode "principal=arn:aws:iam::000000000000:user/dev" \
  http://localhost:7644/_pogi/iam/attach
```

On Google Cloud and Azure, the same step is under `/_pogi/iam/gcp/` and `/_pogi/iam/azure/`:

```bash
curl -X POST --data-urlencode "principal=serviceAccount:<service-account-email>" \
  http://localhost:7644/_pogi/iam/gcp/attach
```

All of these respond with a redirect and no body.

## Undo an attach, or start recording again

| Action | Console | Form post |
|---|---|---|
| Undo an attach | **Undo** on the Record and generate tab, right after the attach | `/_pogi/iam/undo`, `/_pogi/iam/gcp/undo`, `/_pogi/iam/azure/undo` |
| Clear what pogi recorded for one principal | **Restart recording** | `/_pogi/iam/restart` (and the same under `gcp/` and `azure/`), with `principal` |

## Check signatures too

`--validate-signatures` also checks SigV4 request signatures (the way AWS signs requests): headers, presigned URLs and S3 POST policies. It checks them against the default `test` secret, IAM access keys, STS sessions and the identities in `pogi.yaml`. A wrong secret gets `SignatureDoesNotMatch`, as on AWS.

```bash
pogi start --validate-signatures
```

## Define users in pogi.yaml

Users with policies can live in `pogi.yaml`. They then exist at every start and after every `pogi reset`. `pogi config init` writes an annotated file to start from.

```yaml title="pogi.yaml"
identities:
  aws:
    users:
      - name: dev
        accessKey: AKIADEV0000000000001
        secretKey: devsecret
        policies: ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
```

## Limits

- On AWS, enforcement covers identity policies, permissions boundaries, session policies, service control policies (in an organization), role trust policies and the resource policies of S3, SQS, SNS, KMS, Lambda and Secrets Manager. API Gateway resource policies count for their `Deny` statements only. The resource policies of other services, such as EventBridge buses and ECR, are not checked.
- The check after an attach uses no condition keys. A policy that allows a call only under a condition can still read as "would deny".
- Google Cloud checks calls made with the access token of a service account you created in IAM, or of a user (listed in `pogi.yaml`, or any email in a token). Azure checks calls made with the token of a service principal or managed identity. A role assigned to a group counts for its members. Other callers are never checked.
- Session policies and temporary credentials are kept in memory and stop working after a restart.
- pogi reads the claims of a web identity token or a SAML assertion and does not check its signature.
- A managed identity cannot be a member of a group.

## See also

- [Test what your users can do](test-what-your-users-can-do.md)
- [Least privilege tutorial](../tutorials/least-privilege.md)
- [IAM: record, then enforce](../explanation/iam.md)
- [Console](../reference/console.md)
- [REST API](../reference/rest-api.md)
