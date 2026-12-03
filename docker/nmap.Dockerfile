FROM alpine:3.20
RUN apk add --no-cache nmap nmap-scripts
# Sem privilégios: usamos -sT (connect scan), que não exige raw sockets.
USER 1000:1000
ENTRYPOINT ["nmap"]
