---
title: Use several accounts
description: Keep dev, staging and test apart on one pogi, with a 12-digit AWS key, an Organizations account, a second Google Cloud project and a second Azure subscription.
---

# Use several accounts

You'll run dev, staging and test side by side on one pogi. Each gets its own AWS account, Google Cloud project or Azure subscription, and what one makes, the others do not see.

## Before you start

- Run `pogi start` in another terminal.
- Load the settings that point your tools at pogi:

  ```bash
  eval "$(pogi env)"
  ```

- Install the tools for the sections you use: the AWS CLI, `gcloud` and the Azure CLI (`az`).

## AWS: one account for each access key

On AWS, the access key says which account you are. A key of 12 digits acts as that account. Any other key, such as the default `test`, acts as `000000000000`.

1. Check who you are with a 12-digit key:

   ```bash
   AWS_ACCESS_KEY_ID=111111111111 aws sts get-caller-identity
   ```

   ```json title="Output"
   {
       "UserId": "111111111111",
       "Account": "111111111111",
       "Arn": "arn:aws:iam::111111111111:root"
   }
   ```

2. Make a queue as that account, then list queues as another one:

   ```bash
   AWS_ACCESS_KEY_ID=111111111111 aws sqs create-queue --queue-name orders
   AWS_ACCESS_KEY_ID=222222222222 aws sqs list-queues
   ```

   ```json title="Output"
   {
       "QueueUrl": "http://localhost:7644/111111111111/orders"
   }
   {
       "QueueUrls": []
   }
   ```

   The second account sees nothing. It can make its own `orders` queue without a clash.

3. S3 bucket names are shared by every account, as on AWS. A second account that asks for a taken name is refused:

   ```bash
   AWS_ACCESS_KEY_ID=111111111111 aws s3 mb s3://shared-name
   AWS_ACCESS_KEY_ID=222222222222 aws s3 mb s3://shared-name
   ```

   ```text title="Output"
   make_bucket: shared-name
   make_bucket failed: s3://shared-name An error occurred (BucketAlreadyExists) when calling the CreateBucket operation: The requested bucket name is not available. The bucket namespace is shared by all users of the system.
   ```

To give one account a fixed user and key, set `account` on the user in `pogi.yaml`. See [Configuration](../reference/configuration.md).

## AWS: an account made by Organizations

An account that Organizations makes gets a new 12-digit ID and an `OrganizationAccountAccessRole`. You sign in to it by assuming that role.

1. Make an organization and a member account called `dev`:

   ```bash
   aws organizations create-organization --query Organization.Id --output text
   aws organizations create-account --email dev@example.com --account-name dev --query CreateAccountStatus.State --output text
   ```

   ```text title="Output"
   o-c5dg74pkt4
   IN_PROGRESS
   ```

2. Find the new account's ID. It is different each time:

   ```bash
   DEV=$(aws organizations list-accounts --query "Accounts[?Name=='dev'].Id" --output text)
   echo $DEV
   ```

   ```text title="Output"
   427043823771
   ```

3. Assume the role and use the credentials it returns:

   ```bash
   read AK SK TOKEN < <(aws sts assume-role --role-arn arn:aws:iam::$DEV:role/OrganizationAccountAccessRole \
     --role-session-name dev --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
   AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$TOKEN aws sts get-caller-identity --query Arn --output text
   AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$TOKEN aws sqs create-queue --queue-name devq
   ```

   ```text title="Output"
   arn:aws:sts::427043823771:assumed-role/OrganizationAccountAccessRole/dev
   {
       "QueueUrl": "http://localhost:7644/427043823771/devq"
   }
   ```

   The queue is in the `dev` account, so the default account does not list it.

## Google Cloud: one project for each environment

Google Cloud clients name the project in the request, so a project is just a name. pogi makes it the first time you use it.

```bash
gcloud pubsub topics create orders --project=dev-proj
gcloud pubsub topics list --project=staging-proj --format="value(name)"
gcloud pubsub topics list --project=dev-proj --format="value(name)"
```

```text title="Output"
Created topic [projects/dev-proj/topics/orders].
projects/dev-proj/topics/orders
```

The `staging-proj` list is empty, so only the `dev-proj` topic prints.

A Cloud Storage bucket made without a project goes to pogi's default project, `pogi`. Bucket names are shared by every project, as on Google Cloud: a second project that asks for a taken name gets a 409.

## Azure: one subscription for each environment

Azure puts the subscription in every resource ID. The Azure CLI only uses subscriptions it has listed, and pogi lists a new one after something has used it. Sign in as in [Connect your tools](connect-your-tools.md#azure-cli):

```bash
export REQUESTS_CA_BUNDLE="$HOME/.pogi/certs/ca.pem"
export AZURE_CONFIG_DIR="$HOME/.pogi/azure"
az cloud show -n pogi > /dev/null 2>&1 || az cloud register -n pogi --endpoint-resource-manager https://localhost:7644/
az cloud set -n pogi --only-show-errors
az login --service-principal -u 00000000-0000-0000-0000-000000000001 -p secret \
  --tenant 00000000-0000-0000-0000-000000000000 --output none
```

Then make a resource group in a second subscription with a plain request:

```bash
SUB2=22222222-2222-2222-2222-222222222222
TOKEN=$(az account get-access-token --query accessToken -o tsv)
curl -s --cacert "$REQUESTS_CA_BUNDLE" -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"location":"eastus"}' "https://localhost:7644/subscriptions/$SUB2/resourcegroups/app?api-version=2021-04-01" > /dev/null
az account list --refresh --query "[].id" -o tsv
```

```text title="Output"
00000000-0000-0000-0000-000000000000
22222222-2222-2222-2222-222222222222
```

Each subscription has its own groups and resources:

```bash
az group list --subscription $SUB2 --query "[].name" -o tsv
az group list --query "[].name" -o tsv
```

```text title="Output"
app
pogi
```

Some Azure names are DNS names, so they are held once for the whole of Azure: storage accounts, Key Vault, Event Hubs and Service Bus namespaces, and App Configuration stores. A second subscription that asks for a taken name gets a conflict, as on Azure:

```bash
az keyvault create -n shared-vault -g pogi -l eastus --query name -o tsv
az keyvault create -n shared-vault -g app -l eastus --subscription $SUB2 --query name -o tsv
```

```text title="Output"
shared-vault
ERROR: (VaultAlreadyExists) The vault name 'shared-vault' is already in use. Vault names are globally unique so it is possible that the name is already taken.
Code: VaultAlreadyExists
Message: The vault name 'shared-vault' is already in use. Vault names are globally unique so it is possible that the name is already taken.
```

## Manage accounts with `pogi accounts`

The sections above made accounts by using them. `pogi accounts` lists them all, makes new ones, renames them, gives each its own IAM mode and closes them. The same calls are in the [REST API](../reference/rest-api.md#accounts).

1. List every AWS account, Google Cloud project and Azure subscription pogi knows. A row that says "in use, not created" was only named in a request: a 12-digit key, a project in a URL or a subscription in a path.

   ```bash
   pogi accounts ls
   ```

   ```text title="Output"
   CLOUD  ID                                    NAME           STATUS  IAM            
   aws    000000000000                          pogi           active  default (off)  
   aws    111111111111                                         active  default (off)  in use, not created
   aws    222222222222                                         active  default (off)  in use, not created
   aws    427043823771                          dev            active  default (off)  
   gcp    dev-proj                                             active  default (off)  in use, not created
   gcp    pogi                                  pogi           active  default (off)  
   gcp    staging-proj                                         active  default (off)  in use, not created
   azure  00000000-0000-0000-0000-000000000000  pogi           active  default (off)  
   azure  22222222-2222-2222-2222-222222222222  pogi 22222222  active  default (off)  in use, not created
   ```

2. Make an account in each cloud. AWS makes it through Organizations, and makes an organization first when there is none. Google makes a project and Azure a subscription, with the same rules as their own APIs. A name or id that is taken is refused.

   ```bash
   pogi accounts create aws qa --id 333333333333
   pogi accounts create gcp "Shop Backend"
   pogi accounts create azure Platform --id 33333333-3333-3333-3333-333333333333
   ```

   ```text title="Output"
   created aws 333333333333 (qa)
   created gcp shop-backend (Shop Backend)
   created azure 33333333-3333-3333-3333-333333333333 (Platform)
   ```

3. Give one account its own IAM mode. The other accounts keep the global mode. Here `qa` is strict and everything else stays off:

   ```bash
   pogi accounts set 333333333333 --iam strict
   ```

   ```text title="Output"
   aws 333333333333: name "qa", IAM strict (strict)
   ```

   `pogi accounts set <id> --iam default` goes back to the global mode, and `--name` renames an account. See [Switch IAM modes](switch-iam-modes.md).

4. Sign in as an identity of an account. `pogi env --account` adds the lines that sign your tools in to that account, and `--as` picks one of its users, roles, service accounts or service principals (`user:NAME` or `role:NAME` on AWS, `sa:EMAIL` on Google Cloud, `sp:APPID` on Azure). Run it in a subshell, or the keys stay in your shell:

   ```bash
   AWS_ACCESS_KEY_ID=333333333333 aws iam create-user --user-name worker --query User.Arn --output text
   (eval "$(pogi env --account 333333333333 --as user:worker)"; aws sts get-caller-identity --query Arn --output text)
   ```

   ```text title="Output"
   arn:aws:iam::333333333333:user/worker
   arn:aws:iam::333333333333:user/worker
   ```

   A user gets an access key if it has none. A role gets temporary credentials that end after an hour, and `pogi env` says so on stderr. A Google service account gets a key file in the data folder. An Azure service principal gets a new client secret.

5. Close an account. pogi does what the real cloud does: AWS suspends it, Google marks the project for deletion, and Azure disables the subscription. Its resources stay until you reset, and its calls are refused with the cloud's own error.

   ```bash
   pogi accounts rm 333333333333
   AWS_ACCESS_KEY_ID=333333333333 aws sqs list-queues
   ```

   ```text title="Output"
   closed aws 333333333333: its calls are refused now

   aws: [ERROR]: An error occurred (AccountProblem) when calling the ListQueues operation: There is a problem with your AWS account that prevents the operation from completing successfully. Contact AWS Support for further assistance.
   ```

   Google and Azure can undo it with `pogi accounts reopen <id>`. AWS has no reopen, and a `pogi reset` clears it. An Azure subscription that is closed still answers reads and refuses writes. The default account, project and subscription, and an organization's management account, cannot be closed.

You can also declare accounts in `pogi.yaml`, so a team gets the same setup at every start. See [Configuration](../reference/configuration.md#accounts-and-identities).

## Manage accounts in the console

The Accounts page does the same as `pogi accounts`, in the browser. Open it from "Tools" in the sidebar, or from "Manage accounts" in the scope popover.

1. Open `http://localhost:7644/_pogi/accounts`. Each cloud has its own table, with the name, ID, status, resources and IAM mode of every account.
2. Press `c`, or choose "Create account", "Create project" or "Create subscription". Fill in a name and choose Create. A name that is taken stays in the drawer as an error.
3. Change the IAM mode in a row's select. It saves at once and shows a toast.
4. Open a row's "..." menu to rename, close or reopen the account, or choose "Use this account". That sets the console's scope to it and goes to Home.
5. Click a row to open its drawer. It lists the account's identities and what it holds, and under "Credentials for this account" you pick an identity and copy the lines for your tool.

See [Accounts](../reference/console.md#accounts) for every action.

## Switch the console's scope

The console shows one account, project and subscription at a time. Use the scope bar in the header to pick one, by typing an ID or choosing from the list. Choose "All accounts", "All projects" or "All subscriptions" to see everything.

The scope sets which resources the tables, Activity, the Map, search and the cost estimate show. It is also the account a form creates in. The header remembers your choice in a cookie.

The same cut is in the admin API. `?account=` takes a 12-digit AWS account ID:

```bash
curl -s "localhost:7644/_pogi/api/resources?service=sqs&account=$DEV" | head -c 110
```

```text title="Output"
{"sqs":[{"name":"Queues","columns":["Queue","Region","Account","Visible","In flight","Delayed","Type"],"rows":
```

## See also

- [How pogi works: accounts, projects and subscriptions](../explanation/how-pogi-works.md#accounts-projects-and-subscriptions)
- [Configuration](../reference/configuration.md)
- [REST API](../reference/rest-api.md#accounts)
- [CLI: `pogi accounts`](../reference/cli.md#pogi-accounts-list-create-and-close-accounts)
