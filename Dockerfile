# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Build context is the parent folder, because go.mod replaces the protocol
# module with ../patrolon-protocol:
#   docker build -f patrolon-agent-truenas/Dockerfile --target agent .
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH VERSION=0.0.1
WORKDIR /work
COPY patrolon-protocol/ patrolon-protocol/
COPY patrolon-agent-truenas/go.mod patrolon-agent-truenas/go.sum patrolon-agent-truenas/
# hadolint ignore=DL3003
RUN cd patrolon-agent-truenas && GOWORK=off go mod download
COPY patrolon-agent-truenas/src/ patrolon-agent-truenas/src/
COPY patrolon-agent-truenas/LICENSE patrolon-agent-truenas/
WORKDIR /work/patrolon-agent-truenas
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOWORK=off \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/ ./src/cmd/agent \
    && mkdir /out/data /out/licenses \
    && cp LICENSE /out/licenses/patrolon-agent-truenas \
    && cp /usr/local/go/LICENSE /out/licenses/go \
    && cp "$(GOWORK=off go list -m -f '{{.Dir}}' github.com/coder/websocket)/LICENSE.txt" /out/licenses/coder-websocket

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS agent
LABEL org.opencontainers.image.source="https://github.com/patrolon/patrolon-agent-truenas" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.authors="Orkun KARAKUŞ"
COPY --from=build /out/licenses /licenses
COPY --from=build /out/agent /agent
# Holds the agent key, the offline buffer and the last inventory; keep it on a
# volume.
COPY --from=build --chown=64750:64750 /out/data /var/lib/patrolon
# Not the user of Core or the other agents, so their processes and files stay out
# of reach.
USER 64750:64750
ENTRYPOINT ["/agent"]
