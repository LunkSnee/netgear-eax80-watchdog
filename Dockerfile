FROM alpine:3.21
RUN apk add --no-cache python3 \
    && addgroup -g 65532 -S nonroot \
    && adduser -D -H -h /app -s /sbin/nologin -u 65532 -G nonroot nonroot
WORKDIR /app
COPY --chown=65532:65532 eax80_watchdog.py eax80-monitor.sh ./
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["python3", "/app/eax80_watchdog.py"]
CMD ["--watch"]
