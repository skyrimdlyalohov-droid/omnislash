FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/h3lab-vuln .

FROM alpine:3.20
RUN adduser -D -H app
USER app
COPY --from=build /out/h3lab-vuln /usr/local/bin/h3lab-vuln
EXPOSE 8443/udp
ENTRYPOINT ["/usr/local/bin/h3lab-vuln"]
