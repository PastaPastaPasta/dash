# Explorer and faucet for the experimental post-quantum Dash devnet.
# Python's standard library only: nothing is installed or downloaded when the image is built
# (beyond this base image) or when the container starts.
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

RUN adduser -D -H -u 10001 pqx && mkdir /data && chown pqx:pqx /data
WORKDIR /app
COPY pqexplorer /app/pqexplorer

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PQX_DATA_DIR=/data \
    PQX_LISTEN_HOST=0.0.0.0 \
    PQX_LISTEN_PORT=8080

USER pqx
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import os,sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['PQX_LISTEN_PORT'], timeout=4).status == 200 else 1)"
ENTRYPOINT ["python", "-m", "pqexplorer"]
