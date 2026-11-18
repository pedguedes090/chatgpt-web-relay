# ChatGPT anonymous relay — pure Node + N WARP egresses (wireproxy, no TUN needed).
# Fits a 0.2 vCPU / 512 MB container.
FROM node:24-slim

ARG WGCF_VERSION=2.3.1
ARG WIREPROXY_VERSION=1.1.3
# wgcf ships as a PLAIN linux binary (no tarball); wireproxy is a tar.gz
ADD https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VERSION}/wgcf_${WGCF_VERSION}_linux_amd64 /usr/local/bin/wgcf
RUN chmod +x /usr/local/bin/wgcf
ADD https://github.com/pufferffish/wireproxy/releases/download/v${WIREPROXY_VERSION}/wireproxy_linux_amd64.tar.gz /tmp/wireproxy.tar.gz
RUN tar -xzf /tmp/wireproxy.tar.gz -C /usr/local/bin wireproxy && chmod +x /usr/local/bin/wireproxy && rm -f /tmp/*.tar.gz

WORKDIR /app
COPY package.json server.mjs ./
COPY config.json ./
COPY lib lib
COPY public public
COPY research/tls-template-chatgpt.json research/tls-template-chatgpt.json
COPY deploy deploy

ENV NODE_ENV=production
ENV N_EGRESS=4
ENV PORT=8787
EXPOSE 8787
CMD ["sh", "./deploy/entrypoint.sh"]