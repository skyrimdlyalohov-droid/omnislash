FROM alpine:3.20 AS certs

RUN apk add --no-cache openssl \
    && mkdir -p /certs \
    && openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout /certs/key.pem -out /certs/cert.pem -days 3650 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    && chmod 0644 /certs/cert.pem /certs/key.pem

FROM envoyproxy/envoy:v1.31.0

COPY envoy.yaml /etc/envoy/envoy.yaml
COPY --from=certs /certs /etc/envoy/certs

EXPOSE 18083 19901
