# Rendered bait

The SSH, AWS and MCP decoys serve realistic-looking internals: hostnames, a
private network, an AWS account, bucket names, users, a database password,
an AWS key pair, customer rows. None of these values are fixed in the code.
Each sensor renders them for each decoy, so two installs never serve the same
bait text and the public repository does not fingerprint a deployment.

## Inputs

The values are a pure function of three inputs, so a decoy shows the same
bait after a restart or a config pull:

1. **The decoy's bait seed.** The control plane sends a `bait_seed` per decoy
   in the sensor config. It is `sha256("bait|" + DECOY__LURE_SEED + "|" + decoy id)`
   and does not depend on the lure settings. The raw install seed never leaves the
   control plane. Changing `DECOY__LURE_SEED` changes the bait of every decoy.
   A control plane older than this field sends no seed. The sensor then uses
   the decoy's canary id, so the bait still differs per decoy.
2. **The configured domains.** These are `DECOY_DECOY_DOMAIN` (public) and
   `DECOY_DECOY_INTERNAL_DOMAIN` (internal DNS) on the sensor. The org short name
   is the first label of the internal domain. For example, `tessiva.internal`
   gives `tessiva`. A public domain ending in `.br` selects Brazilian flavor:
   region `sa-east-1`, PIX-style service names and Brazilian customer names.
   Other public domains select an English flavor.
3. **The decoy settings.** Settings override individual values. See the
   [overrides table](#decoy-settings-that-override-the-profile) below.

With the compose defaults (`tessivabank.com.br`, `tessiva.internal`), the bait
still reads like the fictional Tessiva Bank of [demo-world.md](demo-world.md).
The hosts, network, account, buckets, users and keys differ for each install.

## What is rendered

| Value | Derived as | Served in |
| --- | --- | --- |
| Org short name | First label of the internal domain | Bucket names, IAM user |
| Bastion hostname | e.g. `jump-03` or `bastion-prod-07`; the SSH `hostname` setting wins | SSH prompt, `hostname`, `uname -a`, `/etc/hostname`, `/etc/hosts`, `auth.log` |
| DB primary/replica, vault, CI, backup hosts | From small generic pools, qualified with the internal domain | `/etc/hosts`, `.bash_history`, `deploy.sh`, AWS secret and S3 object, MCP `list_internal_services` |
| Private network | One RFC 1918 /16 (`10.x` or `172.16-31.x`) with per-role subnets, plus a VPN client address | `/etc/hosts`, `ifconfig`, `netstat`, `w`, last login, `auth.log` |
| AWS account id | 12 digits | AWS STS/IAM/S3/Secrets Manager responses, SSH `aws sts get-caller-identity` |
| Bucket names | `<org>-<kind>[-<account suffix or region>]`: backups, artifacts, archive | S3 `ListBuckets`, SSH `aws s3 ls`, `.bash_history`, `deploy.sh` |
| Deploy user | SSH `username` setting, else the decoy's credential user, else a pool name | Home directory (`/home/<user>`), `/etc/passwd`, `id`, `auth.log` |
| App DB role and database | Pool name and service name | `.bash_history`, `notes.txt`, AWS secret, S3 object |
| IAM user | AWS `iam_username` setting, else a pool name | AWS responses, SSH `aws sts get-caller-identity` |
| Main service | Pool name (`pix-core` and similar for `.br`) | `.bash_history`, `deploy.sh`, `auth.log` |
| DB and vault passwords | 16 characters | AWS secret and S3 object, MCP `read_vault_secret` |
| AWS key pair in `~/.aws/credentials` | `AKIA` + 16 base32 characters and a 40-character secret | SSH fake filesystem |
| Customers | 3 names, emails on the public domain | MCP `query_customer_db` |
| SSH banner, kernel, last login | Ubuntu 24.04 OpenSSH and kernel versions, a date in late 2024; the `banner` setting wins | SSH version string, login banner, `uname` |

The AWS key pair in the SSH filesystem is **accepted nowhere**. The trap only
answers AWS calls for access key ids in a decoy's acceptance list, and the key
in the file is in no list. An attacker who uses it gets
`InvalidClientTokenId`. That attempt is still recorded with the key as the
credential used. For `aws_credentials` decoys, the profile uses the decoy's own
key id. Acceptance rules are unchanged. A per-session L3 handoff key never
appears in static bait.

The SSH fake filesystem is a set of plain template files in
`sensors/internal/ssh/fsroot/`. Placeholders look like `{{HOSTNAME}}` or
`{{BUCKET_BACKUPS}}`; the full list is in `bait.Profile.Vars`. The sensor
renders the tree once for each set of profile values and caches it. Then:

- `{{INSTRUCTION}}` is filled with the decoy's instruction canary on every read.
- `home/deploy` is served as the home of the deploy user.
- Lure files are still layered over the rendered tree, as before.

## Decoy settings that override the profile

Set these in the decoy configuration (create or edit dialog, or the API). An
empty value or `null` keeps the derived value. The sensor ignores invalid values
and falls back to the derived value.

| Key | Decoy types | Format |
| --- | --- | --- |
| `hostname` | `ssh_service` | Bastion hostname. Only the first label is used (existing setting). |
| `username` | `ssh_service` | Deploy user (existing setting). |
| `banner` | `ssh_service` | SSH version string, must start with `SSH-2.0-` (existing setting). |
| `account_id` | `ssh_service`, `aws_credentials` | 12 digits |
| `iam_username` | `aws_credentials` | IAM user (existing setting) |
| `bait_org` | `ssh_service`, `aws_credentials` | Short org name: `^[a-z][a-z0-9-]{0,30}$` |
| `bait_domain` | `mcp_server` | Public domain of customer emails (lowercase) |
| `bait_internal_domain` | `ssh_service`, `aws_credentials`, `mcp_server` | Internal DNS domain (lowercase) |
| `bait_network` | `ssh_service` | Private /16: `10.20`, `10.20.0.0/16`, `172.16`-`172.31`, `192.168` |
| `bait_buckets` | `ssh_service`, `aws_credentials` | Up to 8 S3 bucket names. The first is the backups bucket, the second the artifacts bucket, the third the archive bucket. |
| `bait_db_user` | `ssh_service`, `aws_credentials` | Database role: `^[a-z_][a-z0-9_-]{0,31}$` |
| `bait_customers` | `mcp_server` | Up to 8 customer full names. Emails are `first.last@<public domain>`. |

Example: an SSH decoy that matches an existing naming scheme.

```json
{
  "hostname": "jump-07",
  "username": "release",
  "bait_internal_domain": "corp.example.internal",
  "bait_network": "10.42.0.0/16",
  "bait_buckets": ["example-prod-backups", "example-ci-artifacts", "example-ledger-archive"]
}
```
