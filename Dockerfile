FROM alpine:3.24

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    HOME=/tmp \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/tmp \
    XDG_RUNTIME_DIR=/run

RUN apk add --no-cache \
        python3 \
        py3-flask \
        py3-gunicorn \
        py3-dnspython \
        py3-cryptography \
        py3-yaml \
        py3-idna \
        py3-argon2-cffi \
        nginx \
        knot-utils \
        bind-tools \
        su-exec \
        ca-certificates \
    && addgroup -S -g 1000 ity \
    && adduser -S -D -H -u 1000 -G ity -s /sbin/nologin ity \
    && rm -f /etc/nginx/http.d/default.conf /etc/nginx/conf.d/default.conf \
    && mkdir -p /opt/data/log /opt/data/etc \
    && rm -rf /run /tmp /var/log/nginx /var/lib/nginx \
    && ln -s /dev/shm /run \
    && ln -s /dev/shm /tmp \
    && ln -s /tmp/nginx-log /var/log/nginx \
    && ln -s /tmp/nginx-lib /var/lib/nginx

WORKDIR /app
COPY gunicorn.conf.py ./
COPY src ./src
RUN python3 -m compileall -q /app/src /app/gunicorn.conf.py
COPY deploy/config.example.yaml /usr/local/share/registry/config.example.yaml
COPY deploy/inittab /etc/inittab
COPY bin/ /usr/local/bin/
RUN chmod 755 /usr/local/bin/start_up /usr/local/bin/start_syslog \
        /usr/local/bin/start_api /usr/local/bin/start_nginx \
        /usr/local/bin/start_sweeper /usr/local/bin/start_shutdown \
        /usr/local/bin/healthcheck

VOLUME ["/opt/data"]
EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/healthcheck"]

COPY build.txt /usr/local/etc/build.txt
CMD ["/usr/local/bin/start_up"]
