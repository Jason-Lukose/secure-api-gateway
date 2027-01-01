# Running the demo on Google Cloud

Nothing here has been run against a real project yet. The files are checked
offline only. Expect to fix something the first time.

The cloud demo exists only while you show it. Create it, use it, destroy it.

## What it costs

The prices and free amounts are in [PLAN.md](../PLAN.md), section "Cost",
checked on 2026-12-30. Check them again before you start.

- **The only sure way to pay nothing is the free trial, never upgraded.** Google
  does not bill a trial account.
- On a paid account the demo is close to $0, not guaranteed. A budget alert only
  sends mail. It stops nothing.
- The webhook worker and the gateway have limited free hours. Destroy the demo
  when you are done.
- Keep the images under the free 0.5 GB. One set is about 0.2 GB when
  compressed.

## What you do by hand, once

1. Create a Google Cloud account, with the free trial if you can. You enter the
   card details yourself.
2. Create a new project that holds only this demo. Link it to the billing
   account. Write down the project ID, the project number, and the billing
   account ID.
3. Install the `gcloud` tool. Docker must be running. Terraform 1.17.3 is in
   `bin/tools/`.
4. Sign in: `gcloud auth login`. No key file is needed. Never create one.
5. Enable two APIs that Terraform needs before it can enable the others:

       gcloud services enable serviceusage.googleapis.com cloudresourcemanager.googleapis.com --project PROJECT_ID

6. In the Google console, open "Google Auth Platform". Set up the consent screen
   (External, with yourself as a test user). Create a client of type "Web
   application" with this redirect address, using your project number:

       https://console-PROJECT_NUMBER.us-central1.run.app/auth/callback

   Keep the client ID and secret somewhere safe. Do not put them in a file in
   this folder.
7. Create `deploy/cloud/bootstrap/terraform.tfvars`. Git ignores it.

       billing_account      = "000000-000000-000000"
       github_repository_id = "0"   # gh api repos/OWNER/REPO --jq .id
       github_owner_id      = "0"   # gh api repos/OWNER/REPO --jq .owner.id
       # budget_amount      = 1     # in the billing account's currency

8. If your account is not a trial, also set a spend cap for Cloud Run. Terraform
   cannot do this. In "Billing", "Budgets & alerts", choose "Create budget", then
   "Spend cap enforcement", your project, the service "Cloud Run", and a small
   amount. It pauses Cloud Run only. It does not stop the VM, and it is not
   instant.
   [Google's page](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps)

## Create the demo

    make cloud-up PROJECT=your-project-id

It shows its plan and asks you to type the project ID. Terraform then shows each
change and asks again. Read it before you answer `yes`.

1. **Bootstrap** (`deploy/cloud/bootstrap`): the budget alert first, then APIs,
   two state buckets, the image registry, one service account per program, empty
   secrets, and the trust for GitHub. It stays between demos.
2. **Images**: built, scanned, and pushed. The scan stops on a serious weakness
   that has a fix.
3. **Environment** (`deploy/cloud/environment`): network, VM, passwords,
   certificates, database setup, and the programs. The first time takes several
   minutes.

It asks for the OAuth client ID and secret. They go into Secret Manager, not into
Terraform's state.

Then invite yourself to the console. `up.sh` prints the command, or set
`ADMIN_EMAIL` before you run it. API keys are created in the console. Never
create one with a Cloud Run job: the key would be written to the logs.

If the database job cannot connect, the VM was not ready yet. Run the command
again.

The bootstrap runs with your own login. Everything after it, and `make
cloud-down`, borrows the rights of the account `gw-deploy` for an hour at a time.
That is the same limited account that GitHub uses. The first time, it can take
some minutes until Google accepts this; the script waits for up to 5.

### Check it

1. In the console, create a client named `smoke` in tenant `acme`, and a key for
   it with the scopes `reports:read`, `gateway:webhooks`, and `gateway:events`.
2. Run this. It asks for the key and does not show it:

       make cloud-smoke PROJECT=your-project-id

It checks the tenant addresses, TLS, sign-in, the caller's address in the logs
(T-49), a webhook to the metadata address, that the VM is private (T-83), that a
second `terraform plan` changes nothing, and that the state holds no password or
private key (T-81). `ok` passed, `FAIL` is wrong, and `??` could not be checked,
so do not treat it as passed.

Without a key it skips the checks that need one. Revoke the key afterwards.

Check by hand that the budget exists in the billing page. Do not scan the public
addresses: they belong to Google (S-34).

## Deploy from GitHub

1. In the repository settings, add the variables that the bootstrap printed
   (`terraform output github_variables`). They must be **repository** variables.
2. Create an environment named `demo`. Allow only the branch `main`. Add the
   secrets `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` to it.
3. Start the workflow "Deploy" from `main`. It does nothing while the variables
   are missing.

A deploy from another branch must be refused. Try it once (T-82).

The deploy account can read the database and gateway secrets, and it can run
programs as the other accounts. So anyone who can change `main` can reach all of
the demo's data. Protect `main`.

## Change the passwords

Raise the number and apply again:

    TF_VAR_secrets_version=2 make cloud-up PROJECT=your-project-id

This makes a new VM with an **empty database**. Keep using the same number
afterwards, or destroy the demo and start again. A new OAuth secret also needs a
new number.

If you deploy from GitHub, also set the repository variable `GCP_SECRETS_VERSION`
to the same number. The workflow stops if its plan would delete the database VM.
Zone, tenants, and SSH access are set only by `make cloud-up`; if you changed
them there, do not deploy from GitHub.

The certificates last 30 days. A demo should not live that long.

## Destroy

    make cloud-down PROJECT=your-project-id

This deletes the database for good. Then it lists what is left. You can run the
list alone at any time:

    deploy/cloud/check-empty.sh your-project-id

- `ok` is empty. `LEFT` is something to remove. `??` could not be checked, so do
  not treat it as empty.
- Cloud Run keeps its private addresses for 1 to 2 hours. Deleting the subnet may
  fail until then. Run `make cloud-down` again later. A subnet costs nothing.
- Kept on purpose: the bootstrap, its state, the images, and empty secrets.
- Google's own log buckets `_Default` and `_Required` cannot be deleted.
- A new project has a network named `default` with open firewall rules. This demo
  does not use it. You may delete it by hand.

## Remove everything

The surest way is to delete the project:

    gcloud projects delete your-project-id

Then delete the OAuth client if it still exists, the GitHub variables and
secrets, and the file `deploy/cloud/bootstrap/terraform.tfvars`. Delete
`deploy/cloud/bootstrap/backend_override.tf` too. Check the billing page a few
days later.
