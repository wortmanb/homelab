# Vault address comes from VAULT_ADDR, the token from VAULT_TOKEN (never in git).
provider "vault" {
  address = var.vault_addr
}

data "vault_kv_secret_v2" "cloudflare" {
  mount = var.vault_kv_mount
  name  = var.vault_cloudflare_secret
}

provider "cloudflare" {
  api_token = data.vault_kv_secret_v2.cloudflare.data["api_token"]
}
