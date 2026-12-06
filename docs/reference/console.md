---
title: Console
description: The pages of pogi's web console, and the form posts behind the IAM page.
---

# Console

`http://localhost:7644/_pogi/`

The console is a web page that pogi serves itself. Open it in a browser on your own machine. It is built for a laptop screen.

| Page | Path | What it shows |
|---|---|---|
| [Home](#home) | `/_pogi/` | Services in use, resources and recent calls. |
| [Activity](#activity) | `/_pogi/requests` | Every call, newest first, in the Requests view. Its Flows view is the Flows page. |
| [Flows](#flows) | `/_pogi/flows` | Everything one call set off. |
| [Services](#services) | `/_pogi/services` | All emulated services. |
| [Map](#map) | `/_pogi/map` | How your resources are wired. |
| [Resources](#resources) | `/_pogi/resources/{service}` | Tables of a service's resources. |
| [Tools](#tools) | | SQL, logs, secrets, IAM policy, cost, inbox, chaos, snapshots and connect. |
| [IAM form posts](#iam-form-posts) | `/_pogi/iam/...` | The requests behind the IAM page buttons. |

Press `⌘K` (or `Ctrl+K`) on any page to search services, resources and actions. A cloud picker at the top narrows every page to AWS, Google Cloud or Azure. The sidebar lists the main pages (Home, Activity, Flows, Services and Map), the services that are in use, your pinned services and the tools. The sidebar footer, Home and the Services page show how many services pogi covers, counted as products (the same count as the README). They also show how many have real behavior and how many are Thin.

## Service icons

Each service has an icon: the cloud provider's own icon for it, or, when the provider has none for that service, its category icon (Google Cloud) or one of pogi's plain glyphs. Icons show in the sidebar (in the collapsed sidebar the icon replaces the name, and the name is the tooltip), in the header of each service page, in `⌘K` results and on [Map](#map) nodes. A small colored dot on the icon marks the cloud. The Services page and Home tiles show no icons. The icons are not under pogi's MIT license: see [Third-party icons](https://github.com/nrndev/pogi#third-party-icons).

## In use

A service is "in use" when it has had a call, or when it holds more resources than it started with. A service you fill only from the console shows up too. The built-in defaults (the default resource group, project and users) do not count.

## Deep, Core and Thin

Every service carries one of three badges. Hover a badge to read what it means, or see [Coverage](coverage.md).

- **Deep:** real behavior, plus wiring to other services.
- **Core:** the main API, with real behavior.
- **Thin:** stores your resources and reads them back (create, describe and delete), but nothing runs behind them. That is enough for infrastructure tools such as Terraform.

## Home

`/_pogi/`

Shows how many services are in use (out of the services pogi covers), how many resources they hold, a live feed of recent calls, and quick actions such as saving a [snapshot](../how-to/save-and-load-snapshots.md). On the first run it shows a welcome with your endpoint.

## Activity

`/_pogi/requests`

The **Requests** view shows every call to every service, newest first. Click a call to see its request and response. The same list is in the [REST API](rest-api.md#list-requests). The **Flows** view is the [Flows](#flows) page.

| Filter | Meaning |
|---|---|
| Text box | Matches service, operation, path or error code. |
| **Errors** | Calls with a status of 400 or above. |
| **Chaos** | Calls that a chaos rule changed. |
| **IAM denied** | Calls that IAM refused. |

Changes you make in the console (creating a queue, deleting a row) are listed too, with a small **console** label, so you can see what the console did for you. Reads the console makes to draw its own pages are not listed.

![The Activity page, Requests view: a live table of calls to Cloud Storage, Blob Storage, DynamoDB and Pub/Sub with their status codes.](../images/c-requests.jpg)

## Flows

`/_pogi/flows`

A flow is everything one call set off, across services and clouds: notifications, subscriptions, triggers, retries and dead-letters. Each row shows the first call, the path it took, how many steps there were and how long it all took.

| Filter | Meaning |
|---|---|
| **All** | Every flow. |
| **Failed** | Flows with a failed step. |
| **Slow** | Flows that took more than 1 second. |

![The Activity page, Flows view: each row is one trace, such as S3 to SQS to Pub/Sub to Blob Storage to Event Grid.](../images/c-flows.jpg)

Click a flow to see its steps on a timeline. Click a step for its request and response.

![One flow opened: six steps from an S3 PutObject through SQS, Pub/Sub, Blob Storage and Event Grid, with a timeline.](../images/c-flow.jpg)

## Services

`/_pogi/services`

Lists all the emulated services, grouped by category, with the full name of each (long names wrap to two lines). Star a service to pin it to the sidebar.

## Map

`/_pogi/map`

Shows your resources as boxes, grouped by cloud, with a line for each connection. Click a resource for its connections. You can export the map as SVG. Resources with no connection are hidden, and the legend says how many.

| Mark | Meaning |
|---|---|
| Solid line | A link the service reports from its own settings, such as an S3 bucket notification, an SNS subscription or an event source mapping. |
| Dotted line | A delivery pogi saw at run time, in the last 15 minutes. |
| Red dashed line | A dead-letter route: a dead-letter queue that is set up, or a message pogi moved to one. |
| Pink dot | A delivery in the last 10 seconds. It is red when the delivery failed. |

![The Map page: an S3 bucket wired to an SQS queue, Pub/Sub topics and subscriptions, and storage buckets feeding Eventarc and Event Grid.](../images/c-map.jpg)

## Resources

`/_pogi/resources/{service}`

Click a service under "In use" to browse its resources in tables. Create resources from a form. Every create form has a CLI mirror, which shows the matching command so you can repeat the action in a script.

- **Google forms:** the fields the URL needs (such as `parent`) come first. A `locations/*` part is filled with `us-central1`, so `parent` is complete: `projects/pogi/locations/us-central1`. A part you must name yourself (a key ring) stays empty.
- **Scope:** the pill in the top bar says where the console looks and creates. Click it to change the values. AWS's account, Google Cloud's project and Azure's subscription and resource group are text fields with a list of what pogi holds. The regions and locations are menus. `*` ("All locations") shows everything, and creates then use the default.

  | Cloud | Fields | Shown at first | New resources go to, when the field is `*` |
  |---|---|---|---|
  | AWS | Account, Region | `000000000000`, the server's region | the same |
  | Google Cloud | Project, Location | project `pogi`, the default region (`--gcp-region`, `us-central1`) | the same |
  | Azure | Subscription, Resource group, Location | the default subscription, every group, the default location (`--azure-location`, `eastus`) | group `pogi`, the default location |

  The Location menu holds every region pogi lists, "All locations" and, for Google Cloud, `global` and the multi-regions `US`, `EU` and `ASIA`. The other lists hold every value pogi has, with a resource count. **Reset to defaults** goes back to the default region and clears the rest. A resource whose location is `global` shows in every location. Picking a region (`us-central1`) also shows its zones (`us-central1-a`), and a multi-region holds its regions: a `US` bucket shows under every `us-*` region, `EU` under `europe-*` and `ASIA` under `asia-*`. A table that has no Location column (Service Bus queues, for example) shows its rows whatever the location. With one cloud picked, the pill shows its full scope ("Google Cloud · pogi · us-central1"). With All clouds, it says "All clouds", plus "· N filters" when a value is not the default. Home names the scope of each cloud in use.
- **Hidden rows:** above each table, the bar says what hides rows ("Showing pogi · us-central1 · 2 topics in other projects or locations") and offers a link to show them. The service's resource count says how many rows the scope hides.
- **Form drawer:** the line above a create form says where the new resource goes, in its own cloud ("Kubernetes Engine · pogi · us-central1").
- **Titles:** generated forms and menu items use sentence case: "Create cluster", "Create node pool".
- **Empty pages:** a page with a Create button says "Create one here, or with your CLI, SDK or Terraform". A page without one leaves out "here".
- **Azure resources:** every Azure service page with ARM types has a Create button (a menu when there are several types). It opens the resource editor with the page's type picked. The editor has a Name field, and the ID is built from the scope's subscription, resource group and location (you can still edit it). The starting body works as it is for managed clusters, storage accounts, Key Vaults, Service Bus namespaces and queues, Event Grid topics, virtual networks, PostgreSQL flexible servers, Container Apps environments and apps, container groups, App Service plans and web apps, and Cosmos DB accounts. After a save, the message names the resource ("Managed cluster aks1 saved") and you go back to the page you started from. An editor opened from Resource Manager takes you to the service page that lists the resource, else to Resource Manager. Three pages list what Create makes: Key Vault has a Vaults tab (first, with secret, key and certificate counts), Cosmos DB has an Accounts tab (before Databases), and App Service has an App Service plans tab. Each shows Name, Resource group and Location, and a row opens as JSON.
- **Resource groups:** Resource Manager's Create menu has a short "Create resource group" form (name, location). A group's drawer lists the resources in it, each a link to its service page.
- **Kubernetes clusters:** EKS, GKE and AKS each have a short "Create cluster" form with defaults from the scope.

  | Service | Fields | Notes |
  |---|---|---|
  | EKS | Name, Kubernetes version, Subnets (optional), Role ARN | Role ARN starts as `arn:aws:iam::<account>:role/eks`. With no subnets picked, pogi first makes a VPC and two subnets and the message says so. If the cluster then fails, they are removed again. |
  | GKE | Name, Location, Node count | Location starts as the scope's location. This form replaces the generated "Create cluster" form. |
  | AKS | Name, Resource group, Location, Node count | Group and location start as the scope's. A group that does not exist is made first, and the message says so. |

- **Connect with kubectl:** the drawer of an EKS, GKE or AKS cluster has a "Connect with kubectl" part. When the cluster is ready it has a **Download kubeconfig** button (`GET /_pogi/kubeconfig/<service>/<cluster>`, a file named `<cluster>.kubeconfig`), the command that writes the same file the cloud's own way (`aws eks update-kubeconfig`, `pogi kubeconfig gke`, `az aks get-credentials`), and `kubectl --kubeconfig <cluster>.kubeconfig get nodes`. Before that it says "Available when the cluster is ready". The download answers 404 for an unknown cluster and 409 for one that has no API server yet. The EKS file runs `aws eks get-token` with pogi's test credentials, so it needs the `aws` command.

### Feedback while you work

- **Busy buttons.** While a form is sending, its buttons are locked and the one you pressed says what is happening ("Creating…", "Saving…", "Deleting…"). They come back when the request ends, even if it failed. A double click cannot send twice.
- **Names in messages.** Messages say what happened to which resource: "Bucket photos created", "Queue jobs deleted". After a page reload, the message shows as a green bar at the top of the page.
- **Confirm dialog.** Deleting, resetting and removing ask first in pogi's own dialog. Cancel is selected, Esc cancels, and nothing is sent. Focus goes back to the button you used.
- **Live rows.** While a row is `creating`, `modifying`, `deleting` or in a similar state, the table refreshes itself every 2 seconds. It stops when every row has settled. It waits while you have a row ticked, a menu or drawer open, or a link focused. Rows never show a pop-up on their own: the bell does that.
- **The bell.** It lists failed calls, IAM denials, chaos faults and your resources. Titles use the service name ("Cloud Storage objects.get failed"). "Notify me about" are toggle buttons (`aria-pressed`): Tab to one and press Enter or Space. "See all errors in Activity" opens the Activity page filtered to errors.
- **What counts as an error.** The bell, the sidebar count and Home's Errors card count a call with status 400 or more, except a 404 from a read (a GET or HEAD, or an operation named Get, Describe, Head or List). Looking for something that is not there is normal. Activity's Errors filter still shows every status 400 or more.
- **Toasts.** They wait their turn: a new one shows after the current one is gone (at most 3 wait). A toast stays while the pointer is on it or it has focus. When one check finds several new problems, you get one toast ("3 calls failed · View") that opens the bell.
- **Background work.** When pogi is downloading an image or starting a container for a resource, its status cell says so ("Downloading mariadb:11.4 · 140 of 410 MB", or "Starting…"). A failed row shows the reason in plain words.
- **Activity indicator.** A small dot in the top bar shows while pogi has background work running. Click it to see each task and its progress. It is hidden when nothing is running, and it only pulses if your system allows motion.

Some services have their own pages:

| Service | What you can do |
|---|---|
| S3, Cloud Storage, Blob Storage | Browse, upload and download objects. |
| SQS | Send, peek at and purge messages. |
| Lambda | Invoke a function with a test event. |
| SNS and EventBridge | Publish a message or put an event. |
| DynamoDB | On the **Query** tab: add an item as plain JSON, and edit or delete a row of the results. The query runs again after each write. An item needs the table's key attributes and must be under 400 KB. |
| Pub/Sub | On the **Messages** tab: pull messages from a pull subscription without acking them, then ack the ones you tick. **Pull and ack** does both. Messages you do not ack come back after the ack deadline. |
| Kinesis | On the **Records** tab: put a record on a stream, and read records from a shard, from the oldest or only new ones. |
| Lambda | Invoke a function with a test event (the box starts with `{"hello": "pogi"}`). In a function's drawer, upload a `.zip` to update its code, or edit its environment variables. Delete a function from its row menu or in bulk. "Create event source mapping" links a function to an SQS queue, a Kinesis stream or a DynamoDB stream. |
| Step Functions | On the Run tab, start an execution with a name and a JSON input, and stop one that is running. The new execution opens in the graph. |
| SNS | Publish a message. "Create subscription" subscribes an SQS queue, Lambda function, URL or email address, with raw message delivery and a filter policy if you want them. Delete a subscription from its row menu or in bulk. |
| EventBridge | Put an event. "Put rule" takes a list of targets (Id, ARN and optional Input JSON) and saves them with the rule. Deleting a rule removes its targets first. |

## Tools

The sidebar lists these under "Tools".

| Tool | Path | What it does |
|---|---|---|
| SQL editor | `/_pogi/sql` | Runs SQL against RDS, Cloud SQL and Azure databases. It runs statements inside the database's container, so it needs Docker. |
| Logs | `/_pogi/logs` | Searches CloudWatch Logs (Logs Insights), Azure Monitor (KQL) and Cloud Logging. |
| Secrets | `/_pogi/secrets` | Shows Secrets Manager, SSM, Secret Manager and Key Vault values. A value stays hidden until you reveal it. Every reveal is logged. |
| Accounts | `/_pogi/accounts` | Lists every AWS account, Google Cloud project and Azure subscription, and makes, renames and closes them. See [Accounts](#accounts). |
| IAM | `/_pogi/iam` | One IAM center for each cloud: who exists, what each holds, what a request would get, what pogi decided, and the policy pogi writes from what each identity called. See [IAM center](#iam-center). |
| Cost | `/_pogi/cost` | A rough monthly bill for what is running. See [Estimate cost](../how-to/estimate-cost.md). Its **Terraform** tab prices Terraform code: see [The Terraform page and tab](#the-terraform-page-and-tab). |
| Inbox | `/_pogi/inbox` | Email, SMS and push messages your apps send through SES, SNS, Azure Email and Firebase Auth. pogi keeps them here instead of delivering them. |
| Chaos | `/_pogi/chaos` | Adds and removes chaos rules (rules that make chosen calls fail or slow down). See [Inject chaos](../how-to/inject-chaos.md). |
| Snapshots | `/_pogi/snapshots` | Saves and loads state. See [Save and load snapshots](../how-to/save-and-load-snapshots.md). |
| Connect | `/_pogi/connect` | Copy-ready snippets for your shell, the AWS CLI, Terraform, the SDKs, Google Cloud and Azure. |

The console shows your calls only. Chaos rules never apply to the console itself.

## Accounts

`/_pogi/accounts` shows one table for each cloud: AWS accounts, Google Cloud projects and Azure subscriptions. The cloud switcher in the header shows or hides a table. Press `c` to create.

| Column | What it shows |
|---|---|
| Name and ID | The name, and the ID. The scope's current account has a "Current" tag. |
| Status | "Active", "Closed", or "In use, not created": a 12-digit key, a project in a URL or a subscription in a path that no one made. |
| Resources | How many resources the account holds, counted the same way as the scope lists. |
| IAM mode | "Default" follows the mode for all accounts (the switch on the IAM page). Off, Soft and Strict give this account its own mode. A change saves at once. |

The "..." menu on a row has these actions:

- **Rename** opens the account drawer at its name field. Only accounts made in pogi can be renamed, except AWS, which names any account.
- **Use this account** sets the console's scope to the account, as the scope popover does, and goes to Home.
- **Close** asks first, and says what happens on that cloud. AWS suspends the account, Google marks the project for deletion and Azure disables the subscription. Its calls are refused and its resources stay until a reset. Closed rows move to the bottom of their table.
- **Undelete** (Google Cloud) and **Enable** (Azure) bring a closed account back. AWS has no reopen.

The default account, project and subscription, an organization's management account, and rows that are only in use have no Close action.

**Create** opens a drawer with one form for each cloud. It takes a name, and an optional email (AWS) or project ID (Google Cloud). An AWS create with no organization makes one first, with `000000000000` as the management account. A name or ID that is taken, or one in the wrong format, stays in the drawer as an error.

Click a row to open its drawer. It shows:

- the account's **identities**: AWS users and roles, Google Cloud service accounts, and Azure service principals (these belong to the tenant, so every subscription lists them);
- its **resources by service**. A service name opens that service's page with the console switched to this account;
- **credentials for this account**. Pick root (or the project or subscription itself) or one identity, and copy the lines for the AWS CLI, gcloud, the Azure CLI and Terraform. Picking an AWS user without an access key makes one, a role gets temporary credentials that show when they end, a Google Cloud service account gets a key file, and an Azure app gets a new client secret.

Everything on the page is also in the admin API and the CLI: see [REST API](rest-api.md#accounts) and [`pogi accounts`](cli.md#pogi-accounts-list-create-and-close-accounts).

## IAM center

`/_pogi/iam?c=aws|gcp|azure&tab=...`

One page for each cloud, with five tabs. A tab is a link (`?tab=`), drawn on the server, so the bar works from the keyboard and without JavaScript. Every tab follows the console's account scope: the AWS account, Google Cloud project or Azure subscription picked in the scope popover. With the scope on "all", a tab shows every account, and a new identity goes to the cloud's default one. The **Default for all accounts** switch at the top sets the IAM mode, as on the [Accounts](#accounts) page. With the cloud picker on All clouds, a cloud bar above the tabs picks the cloud.

| Tab | `tab=` | What it does |
|---|---|---|
| Identities | `identities` (the default) | Lists the identities of the scoped account: kind, name (and the ARN on AWS) and when each was made. Google keeps no creation time, so its column is empty. Make and delete identities. A delete asks first. Pick a name to see its keys, or an Azure group's members. |
| Access | `access` | What the picked identity holds, and attach and detach. |
| Simulate | `simulate` | Asks whether a request would be allowed, and shows allow or deny, the reason and what decided it. |
| Decisions | `decisions` | The allow and would-deny log of the scoped account, newest first, 25 to a page (`page=`), up to 1000 entries. |
| Record and generate | `generate` | What each identity called, whether strict mode would deny it, and the least-privilege policy that follows. Attach, undo, download and restart recording are here. See [Switch IAM modes](../how-to/switch-iam-modes.md). |

**What you can make on the Identities tab**

| Cloud | Identities | Keys and secrets |
|---|---|---|
| AWS | Users, groups, and roles (the trust policy box starts out trusting the account) | An access key for a user |
| Google Cloud | Service accounts, and users (these belong to no project: pogi keeps one directory) | A key file for a service account |
| Azure | Users, groups (add and remove members), and service principals | A client secret, made with the service principal |

A new key or secret is shown once, with a copy button, on the page that answers the form. It is never in a URL or in Activity's request or response preview, and a reload does not show it again. The calls go to each cloud's own API inside pogi, so what you make is what the CLIs would make. When the cloud refuses, its own error shows on the page: an empty name, a trust policy that is not JSON, an unknown role, or AWS's `DeleteConflict` for a user that still has a key. Writes to a closed account are refused with the cloud's error.

**Access.** The table shows what the identity holds:

| Cloud | Held | Attach and detach |
|---|---|---|
| AWS | Managed and inline policies, those of the user's groups, and the permissions boundary | A managed policy, by ARN |
| Google Cloud | The bindings of the project's policy, with their conditions | A binding: a role, and an optional condition. An unknown role is refused |
| Azure | Role assignments, including those that come through a group | A role at a scope in the subscription. Assignments through a group are removed on the group |

**Simulate.** The form takes an identity, an action, a resource and the context: condition keys on AWS (one `key=value` per line), a time on Google Cloud (RFC 3339), and "a data action" on Azure. It is a `GET` form, so the address holds the question and a result can be reloaded or shared. It never changes anything. It uses the same check as enforcement.

Everything the tabs read is also in the [REST API](rest-api.md#iam) and [`pogi iam`](cli.md#pogi-iam-see-and-test-iam-on-every-cloud).

## The Terraform page and tab

`/_pogi/terraform` and `/_pogi/cost/terraform`

**Terraform**, under Tools in the sidebar, loads a Terraform folder or a `plan.json` and draws the resources. The Cost page's **Terraform** tab shows the same stack as a table. pogi keeps the last stack that loaded in memory, never on disk. See [Estimate Terraform cost](../how-to/estimate-terraform-cost.md) and [See what a plan changes](../how-to/see-what-a-plan-changes.md).

| Part | Where | What it does |
|---|---|---|
| Start | Terraform page | **Choose folder** uses the browser's own folder picker, **Choose plan.json** takes a plan, and **Try a sample** uses a built-in stack. You can also drop a folder or a plan on the page. The browser sends only Terraform files and plans. `pogi tf diagram` does the same from the command line. |
| Diagram | Terraform page | The resources, their references, and for a plan, what it changes. Group by module or network. Pan, zoom, select and export. A panel beside it shows the selected resource. |
| Export | Terraform page | SVG, PNG, JSON and Markdown. |
| Totals | Cost tab | The monthly cost and one total per cloud. For a plan: the cost before, after and the change. |
| Table | Cost tab | Resources grouped by module, service or cloud, with service, region, monthly price, **What drives it** and a status (assumed, usage, needs a value, free, not priced). Click a row for its price lines and notes. |
| Variable files | both | Chips for each `.tfvars` file in the folder. They turn on and off. |
| Try another size | Cost tab | On a VM, node pool, database or cache. Picking a size is a what-if, and **Reset** undoes it. |
| Open diagram | Cost tab | A link to the Terraform page. With nothing loaded, the tab links there too. |

The files stay on your machine. The page sends them to your pogi, which reads them in memory and keeps nothing on disk.

### Terraform form posts

These are the requests behind the tab. They are not part of the [REST API](rest-api.md), and they may change between releases. The posts follow the [same-origin rule](rest-api.md#same-origin-rule).

| Method and path | What it does |
|---|---|
| `POST /_pogi/terraform` (also `POST /_pogi/cost/terraform`) | One handler for both pages. With files, sent as `multipart/form-data` (each file's name is its path in the folder), the files become the held stack once they load. A failed or too-large upload keeps the old stack. Without files, it uses the held stack, or returns `400` if none is held. Fields: `vars` (a variable file, repeatable), `sizes` (JSON of address to size), `expanded` (a module to draw in full, repeatable), `group` (`module`, `service` or `cloud`: the table), `layout` (`module` or `network`: the diagram), `view` (`table` or `diagram`: which HTML to return), `format` (`json`, `markdown` or `svg` for a download) and `state` (set it to make the other view fields replace the held ones; with files they always do). |
| `GET /_pogi/terraform` | The Terraform page, showing the held stack. |
| `GET /_pogi/cost/terraform/sizes` | The size list for one row, as HTML. Query: `column`, `region`, `current`, `address`, `attr`. |
| `GET /_pogi/terraform/sample` | The built-in sample, as JSON of path to file content. |

pogi checks every file name (relative, no `..`) and the [limits](terraform-cost.md#limits), and returns `400` or `413` with a message when one fails.

## IAM form posts

`/_pogi/iam/...`

These are the requests behind the buttons on the IAM page. They are HTML forms, not JSON: send the fields as `application/x-www-form-urlencoded`. They are not part of the [REST API](rest-api.md), and they may change between releases.

Every `POST` returns `303` with no body, except creating a key or secret on the identity form, which answers `200` with the page that shows it once. A failed action redirects to an address with `err=` in it, so check the `Location` header. These calls follow the [same-origin rule](rest-api.md#same-origin-rule).

| Method and path | Fields | What it does |
|---|---|---|
| `POST /_pogi/iam/mode` | `mode`: `off`, `soft` or `strict` | Sets the IAM mode for all clouds. Any other value is refused: the response redirects to the IAM page with `err=unknown mode`, and the mode does not change. |
| `GET /_pogi/iam/policy` | `principal`: a user or role ARN (the ID AWS gives a resource). `fmt=tf` for Terraform. | Returns the policy recorded for the principal. If nothing is recorded for it, the response is `404` with `nothing recorded for <principal>`. Without `principal`, it is `404` with `missing principal`. |
| `POST /_pogi/iam/attach` | `principal` | Creates or updates the policy `pogi-<name>` and links it to the principal. |
| `POST /_pogi/iam/undo` | `principal`, `policy`, `arn`, `attached` (the version), `prev`, `linked` | Undoes an attach. The attach redirect carries these values. |
| `POST /_pogi/iam/restart` | `principal` | Clears what is recorded for the principal. |
| `GET /_pogi/iam/gcp/snippet` | `principal`: a member such as `serviceAccount:…`. `fmt=tf`. `role=custom`. | Returns the `gcloud` commands, or Terraform, that grant the recorded roles. |
| `POST /_pogi/iam/gcp/attach` | `principal`, `role=custom` | Adds the role bindings to the project. |
| `POST /_pogi/iam/gcp/undo` | `u`, `principal` | Undoes an attach. `u` is in the attach redirect. |
| `POST /_pogi/iam/gcp/restart` | `principal` | Clears what is recorded. |
| `POST /_pogi/iam/identity` | `c`: `aws`, `gcp` or `azure`. `op`, and its fields: `create-user` (`name`; Google: `email`; Azure: `upn`, `display`), `create-group` (`name`), `create-role` (AWS: `name`, `trust`), `create-sa` (Google: `name`, `display`), `create-sp` (Azure: `name`), `create-key` (`id`), `delete` (`id`), `delete-key` (`id`, `key`), `add-member` and `remove-member` (Azure: `id`, `member`) | Makes or deletes an identity or a key in the console's account, project or subscription. `id` is the ARN, the Google member (`user:…`, `serviceAccount:…`) or the Azure object ID. |
| `POST /_pogi/iam/grant` | `c`, `op`: `attach` or `detach`, `id`, and `role` (an AWS policy ARN, a Google role, an Azure role name), `condition` (Google), `scope` (Azure), `arn` (to detach: the AWS policy ARN or the Azure assignment ID) | Attaches or detaches access. |
| `GET /_pogi/iam/azure/policy` | `principal`. `fmt=cli`. | Returns the custom role as JSON, or as Azure CLI commands. |
| `POST /_pogi/iam/azure/attach` | `principal` | Creates the custom role and assigns it. |
| `POST /_pogi/iam/azure/undo` | `principal`, `role`, `roleid`, `assignment`, `scope`, `existed` | Undoes an attach. The attach redirect carries these values. |
| `POST /_pogi/iam/azure/restart` | `principal` | Clears what is recorded. |

Set the mode:

```bash
curl -si -X POST localhost:7644/_pogi/iam/mode -d mode=soft | grep -iE '^(HTTP|location)'
```

```text title="Response"
HTTP/1.1 303 See Other
Location: /_pogi/iam?ok=Enforcement%3A+soft&principal=
```

An unknown mode redirects with an error:

```text title="Response"
HTTP/1.1 303 See Other
Location: /_pogi/iam?err=unknown+mode+%22bogus%22
```

Get the recorded policy for a user:

```bash
curl "localhost:7644/_pogi/iam/policy?principal=arn:aws:iam::000000000000:user/dev"
```

```json title="Response"
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListAllMyBuckets",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "sqs:ListQueues",
      "Resource": "*"
    }
  ]
}
```

Ask for a principal that has no recorded calls and the response is `404` with `nothing recorded for <principal>`.

Attach it. The redirect carries the values that `undo` needs:

```bash
curl -si -X POST localhost:7644/_pogi/iam/attach -d principal=arn:aws:iam::000000000000:user/dev | grep -i '^location'
```

```text title="Response"
Location: /_pogi/iam?arn=arn%3Aaws%3Aiam%3A%3A000000000000%3Apolicy%2Fpogi-dev&attached=v1&linked=1&ok=Attached+v1+of+pogi-dev&policy=pogi-dev&prev=&principal=arn%3Aaws%3Aiam%3A%3A000000000000%3Auser%2Fdev
```

## See also

- [Switch IAM modes](../how-to/switch-iam-modes.md)
- [Flows and the Map](../explanation/flows-and-the-map.md)
- [REST API](rest-api.md)
