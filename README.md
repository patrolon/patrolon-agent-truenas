<div align="center">

<h1>🗄️ Patrolon Agent for TrueNAS</h1>

<h3>Your infrastructure. Always on patrol.</h3>

<p><b>Pools, drives, temperatures and alerts on your phone. Read only, over TLS, nothing to open on the NAS.</b></p>

<p>
  <a href="https://github.com/patrolon/patrolon-agent-truenas/actions/workflows/ci.yml"><img src="https://github.com/patrolon/patrolon-agent-truenas/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/license-AGPL_3.0_or_later-3DD6A3?style=for-the-badge" alt="license AGPL 3.0 or later">
  <img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.27.5">
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/arch-amd64_|_arm64-555555?style=for-the-badge&logo=linux&logoColor=white" alt="arch amd64 | arm64">
  <img src="https://img.shields.io/badge/TrueNAS_SCALE-25.04-0095D5?style=for-the-badge&logo=truenas&logoColor=white" alt="TrueNAS SCALE 25.04">
</p>


<p>
  <a href="https://patrolon.dev/docs"><img src="https://img.shields.io/badge/📖_Read_the_documentation-patrolon.dev%2Fdocs-3DD6A3?style=for-the-badge&labelColor=0d1117" height="48" alt="Read the documentation at patrolon.dev/docs"></a>
</p>

<p>
  <a href="https://github.com/patrolon/patrolon-core">🧠 Core</a> ·
  <a href="https://github.com/patrolon/patrolon-admin">🖥️ Admin</a> ·
  <a href="https://github.com/patrolon/patrolon-agent-linux">🐧 Linux agent</a> ·
  <b>🗄️ TrueNAS agent</b> ·
  <a href="https://github.com/patrolon/patrolon-dockerproxy">🚧 Docker proxy</a> ·
  <a href="https://github.com/patrolon/patrolon-protocol">📜 Protocol</a>
</p>

</div>

The [Patrolon](https://github.com/patrolon) agent for TrueNAS SCALE. It reads the
TrueNAS JSON-RPC API over an encrypted WebSocket and reports to Patrolon Core.
It calls five read methods and nothing else.

> [!NOTE]
> Tested with TrueNAS SCALE 25.04.2.6.

> [!WARNING]
> Connect to TrueNAS's **own** HTTPS port. Through a reverse proxy that ends TLS
> and reaches TrueNAS over plain HTTP, TrueNAS revokes the API key.

## ✨ Highlights

| Feature | What you get |
|---|---|
| 🏊 **Pools** | Status, health, usage, scrub and resilver progress and errors |
| 💽 **Drives** | Model, serial, size, pool and temperature |
| 🚨 **Alerts** | The alerts TrueNAS itself raises |
| 🔒 **Read only by design** | A fixed list of methods in the code, and a key with four read roles |
| 📌 **Certificate pinning** | Self signed certificates work without turning verification off |
| 💾 **Outage proof** | Metrics are buffered; an unreachable NAS keeps its last known state |

## 🧭 How it works

```mermaid
flowchart LR
    nas[("TrueNAS SCALE<br/>JSON-RPC API")]
    agent["agent<br/>user 64750"]
    data[("agent data volume<br/>agent key, buffer,<br/>last inventory")]
    core["Patrolon Core"]

    agent -- "wss:// only, read methods<br/>user bound API key" --> nas
    agent <--> data
    agent -- "HTTPS / WebSocket, outgoing" --> core
```

The API key stays with the agent. Core never receives it and never connects to
TrueNAS.

| Method | Every | Used for |
|---|---|---|
| `pool.query` | 60 s | status, usage, scan, topology |
| `alert.list` | 60 s | alerts |
| `system.info` | 5 min | version, hardware, boot time |
| `disk.query` | 5 min | drives |
| `disk.temperatures` | 5 min | temperatures |

The key needs `POOL_READ`, `DISK_READ`, `REPORTING_READ` and `ALERT_LIST_READ`
only. `system.info` is not covered by them, which is expected.

## 📖 Documentation

Setup, configuration and everyday use live on the website.

| Guide | Inside |
|---|---|
| **[TrueNAS agent](https://patrolon.dev/docs/en/integrations/truenas.html)** | Read only key, certificate pinning, `probe`, pairing, troubleshooting |
| **[Environment variables](https://patrolon.dev/docs/en/install/env.html#truenas-agent)** | Every setting |
| **[Widgets](https://patrolon.dev/docs/en/widgets/)** | The TrueNAS widgets of the app |

## 🛡️ Security promise

* Only `wss://`. There is no option that turns certificate verification off.
* After signing in, only the five read methods above can be called.
* The API key is never logged or sent to Core.
* Distroless image and a non root user.

The full picture is on the **[security page](https://patrolon.dev/docs/en/security.html)**.

<details>
<summary>🔏 <b>Verify the image</b></summary>
<br>

Image: `ghcr.io/patrolon/patrolon-agent-truenas`. Release images carry an SBOM and build provenance and are signed with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (keyless).

```sh
cosign verify ghcr.io/patrolon/patrolon-agent-truenas:0.0.1 \
  --certificate-identity-regexp '^https://github\.com/patrolon/patrolon-agent-truenas/\.github/workflows/ci\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

</details>

## 🧪 Development

`make dev` starts it; `make probe` checks the TrueNAS methods with the settings
of `.env` and prints field names only. More in the **[development guide](https://patrolon.dev/docs/en/development.html)**.

## 🏷️ Releasing

Merge a pull request. When it changes what is shipped (`feat`, `fix`, `perf`,
`refactor`, `revert` or a dependency update), CI releases the next patch version
of the image and tags it.

## ⚖️ License

[GNU Affero General Public License v3.0 or later](LICENSE).

Copyright (C) 2026 Orkun KARAKUŞ

The "Patrolon" name and logo belong to Orkun KARAKUŞ. Derived products must use a different name and logo.

<div align="center">
<br>
<sub>🛡️ Patrolon by <a href="https://orkunkarakus.com">Orkun KARAKUŞ</a></sub>
</div>

## 👨‍💻 Author

<div align="center">

<a href="https://orkunkarakus.com">
  <img src="docs/images/author.svg" width="100%" alt="Designed and built by Orkun KARAKUŞ">
</a>

<p>
  <a href="https://orkunkarakus.com"><img src="https://img.shields.io/badge/🌍_orkunkarakus.com-3DD6A3?style=for-the-badge" alt="orkunkarakus.com"></a>
</p>

</div>
