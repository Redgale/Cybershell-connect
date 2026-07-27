FROM node:20-alpine

# OpenSSL for certificate generation, avahi-tools for mDNS on Linux
RUN apk add --no-cache openssl avahi avahi-tools dbus

WORKDIR /app

COPY package.json ./
RUN npm install --production

COPY . .

# 2222 = HTTPS (local browser), 2223 = HTTP (cloudflared tunnel target)
EXPOSE 2222
EXPOSE 2223

ENV PORT=2222
ENV HTTP_PORT=2223
ENV NODE_ENV=production

# mDNS requires host networking (--network=host) to reach LAN devices.
# Cloudflare Tunnel works with any network mode via port 2223.
CMD ["npm", "start"]
