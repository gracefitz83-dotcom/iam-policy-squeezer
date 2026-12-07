FROM golang:alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY main.go squeezer.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /iam-squeezer .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /iam-squeezer /iam-squeezer
USER nonroot:nonroot
EXPOSE 8000
ENTRYPOINT ["/iam-squeezer"]
