# Builder and runtime bases are pinned by digest. Static binaries (CGO off) so
# the shell-less distroless image can run them.
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
# v2: default build, /diag is the safe resolver.
RUN go build -trimpath -ldflags='-s -w' -o /out/api ./cmd/api
# v1: DELIBERATE LAB WEAKNESS (see internal/api/diag_unsafe.go). Never ship this tag.
RUN go build -trimpath -ldflags='-s -w' -tags lab_unsafe -o /out/api-unsafe ./cmd/api

# v1: has a shell on purpose, so the injection has something to run.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime-unsafe
COPY --from=build /out/api-unsafe /usr/local/bin/api
USER 65532:65532
EXPOSE 8080
CMD ["/usr/local/bin/api"]

# v2: distroless static, no shell, non-root. Last stage so a plain `docker build` yields v2.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime
COPY --from=build /out/api /usr/local/bin/api
USER 65532:65532
EXPOSE 8080
CMD ["/usr/local/bin/api"]
