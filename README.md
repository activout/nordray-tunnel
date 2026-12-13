# Nordray Tunnel

Self-hosted HTTP tunnels deployed entirely into **your own Bunny account**. Unmodified upstream [frp](https://github.com/fatedier/frp) runs as the relay (frps) in Bunny Magic Containers and as the agent (frpc) next to your private services. Visitors reach your services through Bunny CDN with Shield. No Nordray-operated relay, account, telemetry or billing intermediary is involved.

Every claim about Bunny's behaviour below was measured live; see [docs/feasibility.md](docs/feasibility.md).

## Quickstart

Prerequisites: a Bunny account and API key (no account yet? sign up at [bunny.net](https://bunny.net?ref=ch5ir79hyc), affiliate link: Activout gets a commission, you pay the same price), with GitHub Container Registry (`ghcr.io`) connected as an image registry in Magic Containers.

```sh
# With Homebrew on macOS (Apple Silicon) or Linux:
brew install activout/tap/nordray-tunnel

# Or a release binary (Linux and Windows amd64/arm64, macOS Apple Silicon) from
# https://github.com/activout/nordray-tunnel/releases
# (check it against SHA256SUMS, or with
#  gh attestation verify <file> --repo activout/nordray-tunnel), or:
go install github.com/activout/nordray-tunnel/cmd/nordray-tunnel@latest

# Downloads frpc v0.71.1 from the frp GitHub release and verifies it against
# checksums built into nordray-tunnel. --version latest fetches the newest
# release instead (untested, checksum from the release itself).
nordray-tunnel install-frpc

# Prints the resources and costs, asks for confirmation, then provisions.
# The API key is asked for once (hidden) and kept in the OS credential store.
# The relay image defaults to ghcr.io/activout/nordray-tunnel-relay:<version>.
# Images for versions after v1.0.1 have a build provenance attestation:
#  gh attestation verify oci://ghcr.io/activout/nordray-tunnel-relay:<version> --repo activout/nordray-tunnel
nordray-tunnel setup --region DK

# Publish a local service. With the domain in Bunny DNS the record is created;
# otherwise the exact CNAME to create is printed.
nordray-tunnel add web --hostname app.example.se --local http://127.0.0.1:8080

# Run the agent (no Bunny API key needed).
nordray-tunnel run

nordray-tunnel status --remote
```

### A service without a public DNS name

```sh
nordray-tunnel add web --default-hostname --local http://127.0.0.1:8080
# → https://mc-xxxxxxxxxx.b-cdn.net/
```

The service gets the installation's own pull zone hostname. It needs no DNS record and no certificate of its own: Bunny's wildcard `*.b-cdn.net` certificate covers it, so the name never appears in Certificate Transparency logs, which scanners watch for new hostnames. Measured: a custom hostname got scanner traffic within about 15 minutes of its certificate, while a service on the pull zone hostname got none in 16 minutes.

- One such service per installation (the pull zone has one `b-cdn.net` name). The `*.bunny.run` alias of the same zone answers 404.
- The name is hard to guess, not secret. It can leak through links, `Referer` headers, browser history and passive DNS. Anyone who has it can reach the service, so protect anything private with its own login or Nordray Access.

To run the agent on another machine, export its configuration and copy it over a private channel:

```sh
nordray-tunnel agent-config -o agent        # on the operator's machine
nordray-tunnel run --config agent/frpc.toml # on the agent machine
```

`--name` selects an installation (default `default`), so several relays can be managed side by side.

## Architecture

```
visitor ──HTTPS──> app pull zone (Shield, no cache) ──> relay :8080 (frps vhost, routes by Host)
                                                              │ tunnel
agent (frpc) ──wss :443──> tunnel pull zone (WebSockets) ──> relay :7000     (transport wss, default)
agent (frpc) ──frp TLS──> Anycast IPv4 :7000 ─────────────> relay :7000     (transport anycast)
   └── http://127.0.0.1:<port> your service
```

- **Transports** are exclusive: `wss` (default, no fixed cost) or `anycast` (`setup --transport anycast`, one paid IPv4 shared by every agent and service). Switch by running setup again with the other transport.
- **Visitor traffic always goes through the CDN and Shield.** The relay's HTTP port is never published on Anycast, and container ports are not reachable directly.
- frps routes requests by `Host` and answers 404 for hostnames no agent has registered, including the pull zone's default `*.b-cdn.net` and `*.bunny.run` hostnames.
- That 404 shows a self-contained Nordray Tunnel error page (`relay/error.html`, served through frps's `custom404Page`). frps also answers 404 when an agent or its service does not respond, so the page is worded for both. Bunny's own error pages, shown when the relay itself is unreachable, are not changed.

## Trust boundaries

- **Agents** authenticate with one installation token. Every holder of the token is a trusted operator: the token does not limit which hostnames an agent may register. This is not tenant isolation.
- **TLS to the relay is always verified.** frpc skips certificate verification when no CA file is configured (frp v0.71.1, for wss and TLS alike), so the generated configuration always includes `ca.pem`. For `wss` that is the NSS (Mozilla) root set shipped in this binary. For `anycast` it is an installation CA whose private key is discarded after issuing the relay certificate.
- **Visitors** reach services through Shield (WAF in blocking mode, DDoS protection, no learning mode). Their `Authorization` and other headers reach your service unchanged. Like any reverse proxy chain, Bunny and frps add `X-Forwarded-For` (client first, then the CDN edge), `X-Forwarded-Host`, `X-Real-Ip`, `Via` and Bunny's `Cdn-*` headers. frps would report `X-Forwarded-Proto: http`, because Bunny reaches it over HTTP, so the generated agent configuration sets it to `https` and `add` forces HTTPS on the hostname.
- **Origin authentication** is not implemented: services are treated as public websites. Measured so far, the relay is reachable only through its own pull zones (see the feasibility report). Whether other Magic Containers apps can reach it internally has **not been verified yet**. Do not publish anything you would not put on the public internet.
- Shield does not inspect traffic inside the tunnel, only visitor requests.

### What your service sees

Measured live on 31 October 2026 with a service that echoed its request headers:

| Header | At your service |
| --- | --- |
| `Authorization`, cookies, custom headers, `Accept`, `User-Agent`, path and query | **Unchanged** |
| `Host` | The public hostname |
| `X-Forwarded-Proto` | `https` (a client-supplied value is overwritten; plain HTTP is redirected to HTTPS) |
| `X-Forwarded-For` | Real client IP first (a client-supplied value is replaced), then the CDN edge IP |
| `X-Real-Ip` | Real client IP |
| `X-Forwarded-Host` | The public hostname |
| `Via`, `Cdn-*` (request ID, country, pull zone and more) | Added by Bunny |
| `Accept-Encoding` | Set by Bunny (`zstd, br, gzip`) when the client sent none |

A service therefore sees an ordinary reverse proxy chain. If it derives the client IP from `X-Forwarded-For`, take the first entry or `X-Real-Ip`, not the last.

## Secrets

| Secret | Where it lives |
| --- | --- |
| Bunny API key | OS credential store (`nordray-tunnel` / `bunny-api-key`); `--api-key-env NAME` for automation. Never sent to the relay or agent. |
| Tunnel token, relay TLS key, frpc admin password | OS credential store, per installation |
| Tunnel token (agent copy) | `frpc.toml`, mode 0600, because upstream frpc reads it from the file |
| Relay environment | Magic Containers environment variables. **Not a secret store**: visible in the dashboard and echoed by the API. |

`state.json` (in the user config directory, `nordray-tunnel/<name>/`) holds only resource IDs, addresses and public certificates.

## Relay environment

| Variable | Purpose |
| --- | --- |
| `NORDRAY_TUNNEL_TOKEN` | Agent authentication secret, at least 32 characters (the relay refuses to start otherwise) |
| `NORDRAY_LOG_LEVEL` | frps log level, default `info` |
| `NORDRAY_TLS_CERT`, `NORDRAY_TLS_KEY` | PEM certificate and key for direct (Anycast) agents |
| `NORDRAY_TLS_FORCE` | `true` rejects agents without frp TLS; only valid with the anycast transport |

## Costs to check

Recheck [Bunny's pricing](https://bunny.net/docs/magic-containers/pricing?ref=ch5ir79hyc) (affiliate link) before deploying. Checked on 31 October 2026:

- **Container:** $0.02 per CPU-hour, $0.005 per GB-hour of RAM in 64 MB blocks (frps idles in one block).
- **wss:** CDN WebSockets at $0.235 per million connection-minutes (one connection per agent, about $0.01 a month). Every visitor byte crosses the CDN twice: visitor ↔ app zone and relay ↔ agent.
- **anycast:** $2 per IPv4 per month while attached. Tunnel traffic is Magic Containers egress ($0.01/GB in Europe and North America) instead of a second CDN leg.
- **Shield:** free plan.

## Limitations

- HTTPS local targets (`--local https://host:port`) use frp's `http2https` plugin, which **does not verify the target's certificate**: the hop from the agent to the service is encrypted but could be intercepted on the network between them. Prefer `http://127.0.0.1` targets, or HTTPS targets on the same machine. Tracked in [#9](https://github.com/activout/nordray-tunnel/issues/9) and upstream in [fatedier/frp#5590](https://github.com/fatedier/frp/issues/5590).
- One replica in one region. A relay restart or pod recreation interrupts service for about 30 seconds, and agents reconnect on their own.
- No origin authentication gateway (see Trust boundaries).
- Visitor-side WebSockets are not configured.

## Teardown

```sh
nordray-tunnel destroy
```

This deletes the DNS records, the Magic Containers app (with its endpoints and any Anycast IP) and both pull zones, by ID. Bunny keeps pull zones when an app is deleted, so `destroy` deletes them explicitly. The Shield zone cannot be deleted through the API: it stays on the free plan, pointing at the deleted zone. Manually: delete the app in Magic Containers, then the `mc-*` pull zones listed by `nordray-tunnel status`, then the DNS records.

## Development

```sh
go run ./cmd/nordray-tunnel install-frpc -o .bin --frps   # pinned frpc and frps for the e2e tests
go test ./...
```

## Similar projects

- [tunbun](https://github.com/alectrocute/tunbun) is another option: also a Cloudflare Tunnel alternative built on frp, running on Bunny CDN and Magic Containers.

Licensed under the Apache License 2.0. See [NOTICE](NOTICE) for frp's notice.
