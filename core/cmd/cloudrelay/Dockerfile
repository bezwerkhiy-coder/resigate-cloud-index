FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/cloudrelay ./cmd/cloudrelay
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cloudrelay ./cmd/cloudrelay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cloudrelay /cloudrelay
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/cloudrelay"]
