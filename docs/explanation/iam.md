---
title: "IAM: record, then enforce"
description: Why pogi records what your code calls before it enforces anything, and what soft and strict mode are for.
---

# IAM: record, then enforce

## What is the problem?

IAM (the rules for who may call what) controls access in a cloud. Least privilege means code gets the permissions it needs and no more. It is easy to say and hard to do. A tight policy needs every action your code calls and every resource it touches. Most teams do not know that list. So they start with a wide policy such as `AdministratorAccess` and mean to narrow it later. Or they write a narrow one, deploy, and find the missing permission when production fails.

Both are slow and risky, because the feedback comes late, from the real cloud.

## Why record first?

The calls your code makes are the best list of what it needs. pogi sees every call, so it can write that list for you. In `off` or `soft` mode every call is allowed, and pogi writes down the action and resource of each call that comes from an IAM user's access key or an assumed role. A policy built from that list has exactly the actions your code used, narrowed to the resources it touched.

Recording changes nothing about how your code runs. That is why pogi does it by default, even with IAM off. Run your whole test suite once and get a policy, instead of guessing.

## Why enforce second?

A recorded policy is only a claim until something checks it. Strict mode is the check. With the policy attached and strict mode on, a call the policy does not allow fails with `AccessDenied` and the same message AWS gives. If your code still passes its tests, the policy is enough. If it fails, the failure names the action you forgot, on your machine, in seconds.

## What is soft mode for?

Soft mode is the middle step. Every call is allowed, but pogi flags the calls that strict mode would deny, in the IAM page and in Activity. Use it while you build up the policy. Your tests keep passing, and you see the gaps. Switch to strict when the list of "would deny" calls is empty.

| Mode | Calls | Use it to |
|---|---|---|
| `off` | All allowed, still recorded. | Work without thinking about IAM. |
| `soft` | All allowed, would-deny flagged. | Find what your code needs. |
| `strict` | Denied when no policy allows. | Prove the policy is enough. |

## Who is checked?

pogi checks callers that have an identity worth checking.

| Caller | Result |
|---|---|
| The default `test` credentials | Always allowed, never recorded. Your first steps never hit a wall. |
| An account's root (its 12-digit access key) | Has every right, but the account's service control policies apply, and so do other accounts' resource policies. |
| An IAM user's access key, or an assumed role's credentials | Checked. |
| A Lambda function | Acts as its execution role, so a missing grant shows up locally, not in production. |
| Google Cloud | Checks access tokens of service accounts you created, and of users (see below). A binding with a condition counts while the condition holds. |
| Azure | Checks tokens of service principals and managed identities you created. A role assigned to a group counts for the group's members, nested groups too. |

### Google Cloud users and conditions

Google has no IAM API that creates users, so you add them to pogi. List them in `pogi.yaml`:

```yaml
identities:
  gcp:
    users: [alice@example.com]
```

Then `pogi env --account PROJECT --as alice@example.com` writes a credentials file for her. `gcloud` signs in as `user:alice@example.com`, and IAM checks that member. A token for an email that is not in the list is still checked as that user. The list only lets `pogi env` make credentials. The users are saved with `--persist` and in snapshots.

A role binding on policy version 3 can have a condition. pogi reads these keys: `request.time`, `resource.name`, `resource.type` and `resource.service`. It reads these operators and functions: `==`, `!=`, `<`, `>`, `<=`, `>=`, `&&`, `||`, `!`, `startsWith`, `endsWith` and `timestamp()`. `resource.type` and `resource.service` follow Google's names, such as `pubsub.googleapis.com/Topic`. For a create call, `resource.name` is the parent, as in the permission check. A condition that uses anything else is refused when you set the policy, with `INVALID_ARGUMENT` and the part pogi does not support. pogi never reads an unknown condition as true.

### Azure groups and client secrets

A role assignment to a group counts for every user and service principal in it, also through groups nested in groups. A member who leaves the group loses the access. Graph refuses a group that would hold itself.

A sign-in with a client secret is checked when the app has secrets (from `addPassword` or `az ad sp create-for-rbac`). A wrong secret gets `invalid_client` with `AADSTS7000215`. An app with no secrets is let in with any secret. This holds in every IAM mode: a wrong secret is a failed sign-in, not an IAM decision.

## What does an AWS check look at?

In `strict` mode a call must pass every part that applies. Any explicit `Deny` wins.

1. **The caller's identity policies**, inside its permissions boundary and its session policy. A session policy is the `Policy` or `PolicyArns` given to `AssumeRole`, or the `Policy` of `GetFederationToken`. The session can do only what the role (or user) and the session policy both allow.
2. **The policy of the resource.** pogi reads S3 bucket policies, SQS queue policies, SNS topic policies, KMS key policies, Lambda function policies (made by `AddPermission`) and Secrets Manager resource policies. For `AssumeRole`, the resource policy is the role's trust policy.
3. **The service control policies** of the caller's account, if it is a member of an organization. They apply to the account's root too.

The checks use condition keys, such as `aws:SourceIp`, `aws:username`, `aws:PrincipalArn`, `sts:ExternalId` and, for web identity, the token's `:sub` and `:aud`. Only the recorder's re-check, which tests a policy it generated against the calls it recorded, has no condition keys. A policy that allows a call only under a condition can therefore read as "would deny" after an attach.

## How do calls between accounts work?

A call to a resource in another account needs both sides to allow it, as in AWS:

- The resource's policy must name the caller, its role or its account.
- The caller's own policies must allow the call too. The root of an account needs no identity policy.

A queue, topic, key, function, secret or bucket with no policy refuses every other account. Inside one account, an `Allow` that names the caller is enough. An `Allow` that names only the account hands the decision to the caller's identity policies.

Two parts are stricter. A KMS key policy must allow the caller even in its own account, and identity policies count only when the key policy names the account. A role's trust policy must allow whoever assumes it. A trust policy that names a user or role needs no identity policy in the same account. One that names an account does.

`AssumeRole` also checks `DurationSeconds` against the role's `MaxSessionDuration`. It does this in every mode, as AWS does.

## What does pogi not check?

IAM in pogi is not a full copy of IAM in the cloud.

- pogi does not check the resource policies of other services, such as EventBridge buses or ECR. Calls to them across accounts are not refused.
- It does not verify the signature of a web identity token or a SAML assertion. It reads the claims.
- Temporary credentials live in memory. After a restart they stop working, with their session policies.
- A pass in pogi is strong evidence, not proof. The real cloud can still deny a call.

## See also

- [Least privilege tutorial](../tutorials/least-privilege.md)
- [Switch IAM modes](../how-to/switch-iam-modes.md)
- [REST API](../reference/rest-api.md)
- [Console](../reference/console.md)
