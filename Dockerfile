# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS build
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/authmesh ./cmd/api

# Distroless static image: no shell, no package manager, runs as non-root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/authmesh /authmesh
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/authmesh"]
