variable "vault_addr" {
  description = "Vault address"
  type        = string
  default     = "https://192.168.10.101:8200"
}

variable "vault_kv_mount" {
  type    = string
  default = "secret"
}

variable "vault_cloudflare_secret" {
  description = "KV path holding api_token (Zone Settings:Edit, DNS:Edit on hcbent.com and bwortman.us)"
  type        = string
  default     = "cloudflare"
}

variable "zone_ids" {
  description = "Zone IDs by name (look up in the Cloudflare dashboard; not secret)"
  type        = map(string)
  default     = {}
}
