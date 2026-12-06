---
title: Test what your users can do
description: Make an AWS, Google Cloud or Azure identity, give it access, run calls as it in strict mode, and ask pogi whether it may do something.
---

# Test what your users can do

You'll make an identity (a user, role or service account), give it limited access, and see what it can and cannot do. Strict mode refuses any call the identity has no permission for, as the real cloud does.

## Before you start

- Start pogi in strict mode, with the Google user and Azure service principal this page uses. Save this as `pogi.yaml`:

  ```yaml title="pogi.yaml"
  identities:
    gcp:
      users: [alice@example.com]
    azure:
      servicePrincipals: [{name: ci, secret: "${CI_SECRET}"}]
  ```

  ```bash
  CI_SECRET=pick-a-secret pogi start --iam strict
  ```

  Google has no API that creates users, and Azure needs a client secret you choose, so both go in the file. AWS users and Google service accounts are made through the clouds' own commands, below.
- Run `eval "$(pogi env)"` in another terminal. It signs your tools in as the default account's root, which can do everything.
- Install the tools for the clouds you use: the AWS CLI, `gcloud` and the Azure CLI (`az`). For `az`, follow [Connect your tools](connect-your-tools.md#azure).

The same steps work in every cloud: make an identity, give it access, sign in as it, make calls, then ask pogi.

## AWS: a user with one permission

1. Make a user in account `111111111111` and a queue to test against. A 12-digit access key acts as that account's root (see [Use several accounts](use-several-accounts.md)):

   ```bash
   export AWS_ACCESS_KEY_ID=111111111111
   aws iam create-user --user-name alice --query User.Arn --output text
   aws sqs create-queue --queue-name orders --query QueueUrl --output text
   ```

   ```text title="Output"
   arn:aws:iam::111111111111:user/alice
   http://localhost:7644/111111111111/orders
   ```

2. Give `alice` one permission: send messages to `orders`.

   ```bash
   aws iam put-user-policy --user-name alice --policy-name send --policy-document '{
     "Version": "2012-10-17",
     "Statement": [{"Sid": "AllowSend", "Effect": "Allow", "Action": "sqs:SendMessage",
                    "Resource": "arn:aws:sqs:us-east-1:111111111111:orders"}]}'
   ```

3. Get her credentials and make calls as her. `--account` picks the account and `--as` the identity (`user:NAME` or `role:NAME`). Run it in a subshell, so the keys stay out of your shell:

   ```bash
   (eval "$(pogi env --account 111111111111 --as user:alice)"
    aws sts get-caller-identity --query Arn --output text
    aws sqs send-message --queue-url http://localhost:7644/111111111111/orders --message-body hi --query MessageId --output text
    aws sqs delete-queue --queue-url http://localhost:7644/111111111111/orders)
   ```

   ```text title="Output"
   arn:aws:iam::111111111111:user/alice
   19052a99-382f-4dc1-bc08-011aeb5fae48

   aws: [ERROR]: An error occurred (AccessDeniedException) when calling the DeleteQueue operation: User: arn:aws:iam::111111111111:user/alice is not authorized to perform: sqs:DeleteQueue on resource: arn:aws:sqs:us-east-1:111111111111:orders because no identity-based policy allows the sqs:DeleteQueue action
   ```

   The send worked. The delete failed, with AWS's own message. A role works the same way: `--as role:NAME` gives temporary credentials that end after an hour.

4. Ask pogi, without making a call. `pogi iam simulate` takes the identity, the action and the resource:

   ```bash
   pogi iam simulate arn:aws:iam::111111111111:user/alice sqs:SendMessage arn:aws:sqs:us-east-1:111111111111:orders --cloud aws --account 111111111111
   pogi iam simulate arn:aws:iam::111111111111:user/alice sqs:DeleteQueue arn:aws:sqs:us-east-1:111111111111:orders --cloud aws --account 111111111111
   ```

   ```text title="Output"
   allowed: the request is allowed
   by: statement `AllowSend` of the inline policy `send`
   denied: no identity-based policy allows the sqs:DeleteQueue action
   ```

   `by:` names the statement that decided. `--context key=value` sets a condition key, such as `aws:SourceIp=10.0.0.1`.

## Google Cloud: a user with a role

1. The user `alice@example.com` is in `pogi.yaml`. Create a topic as the default identity, then give her the Pub/Sub Viewer role on the project:

   ```bash
   gcloud pubsub topics create orders
   gcloud projects add-iam-policy-binding pogi --member=user:alice@example.com --role=roles/pubsub.viewer
   ```

   A binding can have a condition, such as `request.time < timestamp("2099-01-01T00:00:00Z")`. See [IAM: record, then enforce](../explanation/iam.md#google-cloud-users-and-conditions).

2. Sign in as her. `gcloud` prefers an access token to a credentials file, so unset the two variables that `pogi env` set:

   ```bash
   (unset CLOUDSDK_AUTH_ACCESS_TOKEN CLOUDSDK_AUTH_ACCESS_TOKEN_FILE
    eval "$(pogi env --account pogi --as alice@example.com)"
    gcloud pubsub topics list --format="value(name)"
    gcloud pubsub topics delete orders)
   ```

   ```text title="Output"
   projects/pogi/topics/orders
   ERROR: Failed to delete topic [projects/pogi/topics/orders]: Permission 'pubsub.topics.delete' denied on resource '//pubsub.googleapis.com/projects/pogi/topics/orders' (or it may not exist). This command is authenticated as None using the credentials in <data folder>/credentials/pogi-user_alice_example.com.json, specified by the [auth/credential_file_override] property.
   ERROR: (gcloud.pubsub.topics.delete) Failed to delete the following: [orders].
   ```

   For a service account, make it with `gcloud iam service-accounts create` and use `--as sa:EMAIL`.

3. Ask pogi. For Google Cloud the action is a permission:

   ```bash
   pogi iam simulate user:alice@example.com pubsub.topics.get projects/pogi/topics/orders --cloud gcp
   pogi iam simulate user:alice@example.com pubsub.topics.delete projects/pogi/topics/orders --cloud gcp
   ```

   ```text title="Output"
   allowed: the request is allowed
   by: the binding of role `roles/pubsub.viewer` to user:alice@example.com on projects/pogi
   denied: user:alice@example.com has no role that grants pubsub.topics.delete
   ```

## Azure: a service principal with a role

1. The service principal `ci` is in `pogi.yaml`. Find its client ID and give it the Reader role on the subscription:

   ```bash
   APP=$(az ad sp list --display-name ci --query "[0].appId" -o tsv)
   az role assignment create --assignee $APP --role Reader --scope /subscriptions/00000000-0000-0000-0000-000000000000
   az group create -n demo
   ```

2. Sign in as it. `pogi env` adds a new client secret for the app, and says so on stderr. Use a separate Azure config folder, so this sign-in does not replace your own:

   ```bash
   (eval "$(pogi env --account 00000000-0000-0000-0000-000000000000 --as sp:$APP)"
    export AZURE_CONFIG_DIR=/tmp/az-ci
    az cloud register -n pogi --endpoint-resource-manager https://localhost:7644/
    az cloud set -n pogi
    az login --service-principal -u $AZURE_CLIENT_ID -p $AZURE_CLIENT_SECRET --tenant $AZURE_TENANT_ID --output none
    az group list --query "[].name" -o tsv
    az group create -n blocked)
   ```

   ```text title="Output"
   demo
   pogi
   ERROR: (AuthorizationFailed) The client '383c4301-c2d3-4c9a-8eec-64ae094f0edc' with object id '383c4301-c2d3-4c9a-8eec-64ae094f0edc' does not have authorization to perform action 'Microsoft.Resources/subscriptions/resourceGroups/write' over scope '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/blocked' or the scope is invalid. If access was recently granted, please refresh your credentials.
   ```

   The `az` run needs `REQUESTS_CA_BUNDLE` set to pogi's CA, as in [Connect your tools](connect-your-tools.md#azure).

3. Ask pogi. For Azure the identity is the object ID, and the resource is a full resource ID:

   ```bash
   pogi iam simulate 383c4301-c2d3-4c9a-8eec-64ae094f0edc Microsoft.Resources/subscriptions/resourceGroups/write \
     /subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/demo --cloud azure
   ```

   ```text title="Output"
   denied: no role assignment at /subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/demo allows Microsoft.Resources/subscriptions/resourceGroups/write
   ```

   A role assigned to a group counts for every member of the group.

## See what an identity holds and what was refused

```bash
pogi iam access arn:aws:iam::111111111111:user/alice --cloud aws --account 111111111111
pogi iam decisions --cloud aws --account 111111111111 --limit 2
```

```text title="Output"
KIND    NAME  SCOPE  VIA  CONDITION  
inline  send                         
ID  CLOUD  ACCOUNT       SERVICE  OP           DECISION                                                                          
11  aws    111111111111  sqs      DeleteQueue  deny sqs:DeleteQueue: no identity-based policy allows the sqs:DeleteQueue action  
10  aws    111111111111  sqs      SendMessage  allow sqs:SendMessage                                                             
```

The console does the same on each cloud's IAM page. Its **Simulate** tab asks the same question, with a form for the identity, action, resource and conditions. **Identities** and **Access** list who exists and what each holds, and **Decisions** is this log.

## Limits

- pogi does not check a call made with the default `test` credentials. Sign in as an identity, as above.
- Session policies and temporary credentials are kept in memory and stop working after a restart.
- pogi reads the claims of a web identity token or a SAML assertion and does not check its signature.
- A managed identity cannot be a member of a group.

## See also

- [Switch IAM modes](switch-iam-modes.md)
- [Use several accounts](use-several-accounts.md)
- [IAM: record, then enforce](../explanation/iam.md)
- [pogi iam](../reference/cli.md#pogi-iam-see-and-test-iam-on-every-cloud)
