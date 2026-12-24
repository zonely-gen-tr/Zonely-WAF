FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod main.go motd.go ./
RUN CGO_ENABLED=0 go build -o /proxy .
FROM scratch
COPY --from=builder /proxy /proxy
USER 65532:65532
ENTRYPOINT ["/proxy"]
