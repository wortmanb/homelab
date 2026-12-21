# tf/cloudflare

Cloudflare zone settings for `hcbent.com` and `bwortman.us` (HCB-520, PQC plan HCB-517).

Status: **scaffold only**. Nothing is imported or applied yet.

## Token
Least-privilege API token (Zone Settings:Edit, DNS:Edit, zones `hcbent.com` and `bwortman.us`)
stored in Vault at `secret/cloudflare`, key `api_token`. Export `VAULT_TOKEN`; never put it in git.

## Workflow
1. Fill `zone_ids` in an untracked `terraform.tfvars`.
2. `terraform init`, then `terraform import` each zone setting and DNS record (see `imports.md`)
   until `terraform plan` is a no-op.
3. Add `settings.tf` (separate commit), show the plan in the PR, apply settings only.
4. `makerspace.cchs.hcbent.com` is a stray record (Universal SSL does not cover second-level
   subdomains; intended name `cchs.makerspace.hcbent.com`). Import it, do NOT delete it.
