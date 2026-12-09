FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/h3lab-backend .

FROM alpine:3.20
RUN adduser -D -H app
USER app
COPY --from=build /out/h3lab-backend /usr/local/bin/h3lab-backend
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/h3lab-backend"]
