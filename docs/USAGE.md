# Usage

How to run the agent. The repository holds no compose file; copy the example
below to `compose.yaml`. It can run on the NAS itself or on any machine that
reaches it.

Tested with TrueNAS SCALE 25.04.2.6.

> [!WARNING]
> `TRUENAS_URL` must point at TrueNAS's **own** HTTPS port. Through a reverse
> proxy that ends TLS and reaches TrueNAS over plain HTTP, TrueNAS **revokes**
> the API key. With a changed port, put it in the address, such as
> `wss://nas.example.lan:8443`.

## 1. A user that can only read the storage state

The agent needs four roles and no more. Do not use **Read-Only Admin** or a full
administrator: Read-Only Admin covers far more than this, reading files included.

1. Under **Credentials > Groups**, create a group, for example `patrolon`.
2. Under **Credentials > Groups > Privileges**, add a privilege for that group
   with exactly these roles, and without web shell access:

   | Role | For |
   |---|---|
   | `POOL_READ` | pools, their usage and scans |
   | `DISK_READ` | drives |
   | `REPORTING_READ` | drive temperatures |
   | `ALERT_LIST_READ` | alerts |

3. Under **Credentials > Users**, create a user only for Patrolon in that group,
   with the shell `nologin` and no SSH login, SMB access or `sudo`. Do not name it in
   any share or dataset permission.
4. Create an API key **for that user** and save it to a file. TrueNAS shows it
   once. It has the form `number-text`; paste all of it, the leading number
   included.

```sh
umask 077
cat > truenas_api_key        # paste the key, then Ctrl+D
chown 64750:64750 truenas_api_key
chmod 400 truenas_api_key
```

TrueNAS revokes a key that is sent over an unencrypted connection, so the agent
accepts `wss://` only.

`TRUENAS_URL` and the key are enough. The agent then signs in with
`auth.login_with_api_key`, which TrueNAS plans to remove. Set `TRUENAS_USERNAME`
to the user the key belongs to and it uses `auth.login_ex` instead.

The roles govern the API only. Shares that are open to every user or to guests
stay open to this one too, which is why it gets no SMB or SSH access.

`system.info` is not covered by these roles. The NAS then appears without its
version, model and uptime, under `PATROLON_HOST_NAME` or the host name in
`TRUENAS_URL`.

## 2. Pin the certificate

TrueNAS usually has a self signed certificate. Print its fingerprint:

```sh
docker run --rm -e TRUENAS_URL=wss://nas.example.lan \
  ghcr.io/patrolon/patrolon-agent-truenas:latest fingerprint
```

Compare it with the certificate on the NAS itself, for example in its shell, with
the file of the certificate the web interface uses:

```sh
openssl x509 -noout -fingerprint -sha256 -in /etc/certificates/NAME.crt
```

Set the value as `TRUENAS_TLS_FINGERPRINT` only when both match. With a
certificate from a public or your own CA, leave it unset (`SSL_CERT_FILE` adds a
private CA). No setting turns verification off.

## 3. Check what your system answers

```sh
docker run --rm \
  -e TRUENAS_URL=wss://nas.example.lan \
  -e TRUENAS_TLS_FINGERPRINT=AB:CD:... \
  -e TRUENAS_API_KEY_FILE=/run/secrets/truenas_api_key \
  -v "$PWD/truenas_api_key:/run/secrets/truenas_api_key:ro" \
  ghcr.io/patrolon/patrolon-agent-truenas:latest probe
```

It calls each of the five methods once and prints whether it works and which
field names come back. With the roles above, `system.info: not authorized
(optional)` is expected; the other four must say `OK`. It prints no values, serial numbers or keys, so the output
can be shared in an issue.

## 4. Pair and start

Get a code from Core, valid for five minutes, on the admin page or where Core is
deployed:

```sh
docker compose exec core /patrolon-core pair --agent
```

Then, next to the `compose.yaml`:

```sh
PATROLON_CORE_URL=https://core.example.com \
PATROLON_PAIRING_CODE=XXXXXXXX \
TRUENAS_URL=wss://nas.example.lan \
TRUENAS_TLS_FINGERPRINT=AB:CD:... \
docker compose up -d
```

The code works once. The agent stores its key in the `agent-data` volume.

## Example compose.yaml

No image exists before the first release, `v0.0.1`; until then
[build it yourself](#building-the-image-yourself).

```yaml
name: patrolon-agent-truenas

services:
  agent:
    image: ghcr.io/patrolon/patrolon-agent-truenas:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    pids_limit: 128
    environment:
      PATROLON_CORE_URL: ${PATROLON_CORE_URL:?set PATROLON_CORE_URL}
      PATROLON_PAIRING_CODE: ${PATROLON_PAIRING_CODE:-}
      # "true" accepts an unencrypted http:// Core on another machine.
      PATROLON_ALLOW_HTTP: ${PATROLON_ALLOW_HTTP:-}
      TRUENAS_URL: ${TRUENAS_URL:?set TRUENAS_URL}
      TRUENAS_USERNAME: ${TRUENAS_USERNAME:-}
      TRUENAS_TLS_FINGERPRINT: ${TRUENAS_TLS_FINGERPRINT:-}
      TRUENAS_API_KEY_FILE: /run/secrets/truenas_api_key
    volumes:
      - agent-data:/var/lib/patrolon
      # Readable by user 64750 only.
      - ./truenas_api_key:/run/secrets/truenas_api_key:ro

volumes:
  agent-data:
```

Every setting is listed in the [website](https://patrolon.dev/docs/en/install/env.html#truenas-agent).

## When the NAS cannot be read

The agent stays connected to Core, marks the NAS system as down and keeps the
pools, drives and alerts it last knew. After a refused sign in it waits ten
minutes before trying again.

## Building the image yourself

With `patrolon-protocol` checked out next to this repository, from their parent
folder:

```sh
docker build -f patrolon-agent-truenas/Dockerfile \
  -t ghcr.io/patrolon/patrolon-agent-truenas:latest .
```
