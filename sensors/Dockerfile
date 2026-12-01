# Sensor images: `trap` and `ssh` targets. Static binaries on distroless nonroot.
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trap ./cmd/trap \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ssh ./cmd/ssh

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
