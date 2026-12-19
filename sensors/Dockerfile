# Sensor images: `trap`, `ssh` and `dns` targets. Static binaries on distroless nonroot.
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trap ./cmd/trap \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ssh ./cmd/ssh \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dns ./cmd/dns

FROM gcr.io/distroless/static-debian12:nonroot AS trap
COPY --from=build /out/trap /trap
USER 65532:65532
EXPOSE 8081 5433
ENTRYPOINT ["/trap"]

FROM gcr.io/distroless/static-debian12:nonroot AS ssh
COPY --from=build /out/ssh /ssh
USER 65532:65532
EXPOSE 2222
ENTRYPOINT ["/ssh"]

FROM gcr.io/distroless/static-debian12:nonroot AS dns
COPY --from=build /out/dns /dns
USER 65532:65532
EXPOSE 5353/udp 5353/tcp
ENTRYPOINT ["/dns"]
