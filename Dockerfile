# The login hub: one Go binary (with the admin UI embedded) and CA roots (for oauth.telegram.org and the bot API). The database
# lives on the volume at /data; nothing about people is in the image.
# Go pinned by digest (multi-platform index), as in Running Club: a re-pushed tag can't change what gets built.
# To update: docker pull golang:<new>-alpine && docker image inspect golang:<new>-alpine --format '{{index .RepoDigests 0}}'
# The admin UI (SvelteKit), built here so the image never depends on a build left on the Mac
FROM node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS admin
WORKDIR /admin
COPY admin/package.json admin/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY admin/ ./
RUN npm run build

FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY admin/embed.go admin/
COPY --from=admin /admin/build/ admin/build/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /hub ./cmd/hub && mkdir -p /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /hub /hub
# the volume mounts here; without one (a local run) the directory still belongs to the hub's user
COPY --from=build --chown=65534:65534 /out/data /data
USER 65534:65534
ENV DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["/hub"]
