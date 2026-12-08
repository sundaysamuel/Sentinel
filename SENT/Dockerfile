# Cyber Suite on Linux. Build:  docker build -t cyber-suite .
# The application listens on 8090 INSIDE the container network only; TLS is terminated by the
# reverse proxy in docker-compose.yml. Never publish port 8090 to the internet.
FROM mcr.microsoft.com/powershell:7.4-ubuntu-22.04
RUN useradd --system --create-home --uid 10001 cybersuite \
 && mkdir -p /app /var/lib/cybersuite/data /var/lib/cybersuite/reports /etc/cybersuite \
 && chown -R cybersuite /var/lib/cybersuite /etc/cybersuite
WORKDIR /app
COPY --chown=root:root backend ./backend
COPY --chown=root:root web ./web
COPY --chown=root:root docker/healthcheck.ps1 ./healthcheck.ps1
USER cybersuite
ENV CYBERSUITE_BIND=0.0.0.0
ENV PORT=8090
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 CMD ["pwsh", "-NoProfile", "-File", "/app/healthcheck.ps1"]
ENTRYPOINT ["pwsh", "-NoProfile", "-File", "/app/backend/server.ps1", "-DataDir", "/var/lib/cybersuite/data", "-ReportsDir", "/var/lib/cybersuite/reports", "-ConfigPath", "/etc/cybersuite/config.json", "-Quiet"]
