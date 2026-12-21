# Import order
Provider v4 resources: `cloudflare_zone_settings_override` (import by zone id),
`cloudflare_record` (`<zone_id>/<record_id>`), `cloudflare_tunnel_config` if the tunnel is API-managed.
Use `cloudflare_zone_settings_override` only after the first no-op plan.
