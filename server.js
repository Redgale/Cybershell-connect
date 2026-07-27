/**
 * CyberShell — Web SSH Gateway
 * Node.js backend: HTTPS + HTTP + WebSocket (WSS/WS) + SSH2 + mDNS
 *
 * Ports:
 *   PORT      (default 2222) — HTTPS/WSS  — local browser access
 *   HTTP_PORT (default 2223) — HTTP/WS    — Cloudflare Tunnel target
 *
 * Cloudflare quick-share:
 *   cloudflared tunnel --url http://localhost:2223
 */

'use strict';

const express    = require('express');
const https      = require('https');
const http       = require('http');
const WebSocket  = require('ws');
const { Client } = require('ssh2');
const { Bonjour } = require('bonjour-service');
const fs         = require('fs');
const path       = require('path');
const crypto     = require('crypto');
const os         = require('os');
const { execSync } = require('child_process');

// ─── Configuration ─────────────────────────────────────────────────────────

const PORT      = parseInt(process.env.PORT      || '2222', 10);
const HTTP_PORT = parseInt(process.env.HTTP_PORT || '2223', 10); // plain HTTP for cloudflared

// mDNS hostname — set MDNS_NAME env var to override (e.g. MDNS_NAME=devbox → devbox.local)
const MDNS_NAME = (process.env.MDNS_NAME || 'cybershell').replace(/\.local$/i, '');
const MDNS_HOST = `${MDNS_NAME}.local`;

const CERT_DIR      = path.join(__dirname, 'certs');
const KEY_FILE      = path.join(CERT_DIR, 'server.key');
const CERT_FILE     = path.join(CERT_DIR, 'server.cert');
const HOSTNAME_FILE = path.join(CERT_DIR, 'hostname');
const RATE_MAX      = 10;
const RATE_WINDOW   = 60_000;
const SSH_TIMEOUT   = 15_000;
const KEEPALIVE_MS  = 30_000;

// ─── TLS Certificate ─────────────────────────────────────────────────────────

function ensureCertificate() {
  if (!fs.existsSync(CERT_DIR)) fs.mkdirSync(CERT_DIR, { recursive: true });

  const savedHostname = fs.existsSync(HOSTNAME_FILE)
    ? fs.readFileSync(HOSTNAME_FILE, 'utf8').trim()
    : null;

  const needsRegen =
    !fs.existsSync(KEY_FILE)  ||
    !fs.existsSync(CERT_FILE) ||
    savedHostname !== MDNS_HOST;

  if (needsRegen) {
    if (savedHostname && savedHostname !== MDNS_HOST) {
      console.log(`[TLS] mDNS hostname changed (${savedHostname} → ${MDNS_HOST}), regenerating certificate…`);
    } else {
      console.log('[TLS] Generating self-signed certificate (4096-bit RSA, valid 10 years)…');
    }
    try {
      execSync(
        `openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes ` +
        `-keyout "${KEY_FILE}" -out "${CERT_FILE}" ` +
        `-subj "/CN=${MDNS_HOST}/O=CyberShell/OU=SSH Gateway" ` +
        `-addext "subjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost,DNS:${MDNS_HOST}"`,
        { stdio: 'pipe' }
      );
      fs.chmodSync(KEY_FILE, 0o600);
      fs.writeFileSync(HOSTNAME_FILE, MDNS_HOST, 'utf8');
      console.log(`[TLS] Certificate written to ./certs/  (SAN covers ${MDNS_HOST})`);
    } catch (err) {
      console.error('[TLS] openssl failed — install openssl or supply certs manually:\n', err.message);
      process.exit(1);
    }
  }

  return {
    key:  fs.readFileSync(KEY_FILE),
    cert: fs.readFileSync(CERT_FILE),
  };
}

// ─── Express App ─────────────────────────────────────────────────────────────

const app = express();

app.use(express.static(path.join(__dirname, 'public')));
app.use('/xterm',           express.static(path.join(__dirname, 'node_modules/@xterm/xterm')));
app.use('/xterm-addon-fit', express.static(path.join(__dirname, 'node_modules/@xterm/addon-fit')));

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// ─── Servers (HTTPS for local, HTTP for Cloudflare Tunnel) ───────────────────

const tlsOpts    = ensureCertificate();
const httpsServer = https.createServer(tlsOpts, app);
const httpServer  = http.createServer(app);   // plain HTTP — cloudflared points here

// ─── WebSocket Servers ───────────────────────────────────────────────────────

const wssSecure = new WebSocket.Server({ server: httpsServer }); // wss:// on PORT
const wssPlain  = new WebSocket.Server({ server: httpServer  }); // ws://  on HTTP_PORT

// ─── Rate Limiting ────────────────────────────────────────────────────────────

/** @type {Map<string, {count: number, windowStart: number}>} */
const rateLimitStore = new Map();

function isRateLimited(ip) {
  const now = Date.now();
  let rec = rateLimitStore.get(ip);
  if (!rec || now - rec.windowStart > RATE_WINDOW) {
    rec = { count: 0, windowStart: now };
  }
  rec.count++;
  rateLimitStore.set(ip, rec);
  return rec.count > RATE_MAX;
}

setInterval(() => {
  const cutoff = Date.now() - RATE_WINDOW * 2;
  for (const [ip, rec] of rateLimitStore) {
    if (rec.windowStart < cutoff) rateLimitStore.delete(ip);
  }
}, 5 * 60_000);

// ─── WebSocket → SSH Bridge ───────────────────────────────────────────────────

function attachBridge(wss) {
  wss.on('connection', (ws, req) => {
    const clientIP = (
      req.headers['x-forwarded-for']?.split(',')[0].trim() ||
      req.socket.remoteAddress
    );

    let sshConn    = null;
    let shellStream = null;
    let connected  = false;

    const send = (obj) => {
      if (ws.readyState === WebSocket.OPEN) {
        try { ws.send(JSON.stringify(obj)); } catch {}
      }
    };

    const cleanup = () => {
      connected = false;
      if (shellStream) { try { shellStream.end(); } catch {} shellStream = null; }
      if (sshConn)     { try { sshConn.end();     } catch {} sshConn    = null; }
    };

    ws.on('message', (rawData) => {
      let msg;
      try { msg = JSON.parse(rawData.toString()); }
      catch { return; }

      switch (msg.type) {

        case 'connect': {
          if (connected) {
            send({ type: 'error', message: 'Already connected. Disconnect first.' });
            return;
          }
          if (isRateLimited(clientIP)) {
            send({ type: 'error', message: 'Too many connection attempts. Wait 60 seconds.' });
            return;
          }

          const { host, port = 22, username, password, rows = 24, cols = 80 } = msg;

          if (!host || !username || !password) {
            send({ type: 'error', message: 'Host, username, and password are required.' });
            return;
          }
          if (!/^[\w.\-[\]:]+$/.test(host)) {
            send({ type: 'error', message: 'Invalid host address.' });
            return;
          }
          if (!/^[\w.\-@+]+$/.test(username)) {
            send({ type: 'error', message: 'Invalid username.' });
            return;
          }
          const sshPort = parseInt(port, 10);
          if (isNaN(sshPort) || sshPort < 1 || sshPort > 65535) {
            send({ type: 'error', message: 'Invalid port number.' });
            return;
          }

          sshConn = new Client();

          sshConn.on('ready', () => {
            sshConn.shell(
              {
                term: 'xterm-256color',
                rows: Math.max(1, parseInt(rows, 10) || 24),
                cols: Math.max(1, parseInt(cols, 10) || 80),
              },
              (err, stream) => {
                if (err) {
                  send({ type: 'error', message: `Shell error: ${err.message}` });
                  cleanup();
                  return;
                }

                shellStream = stream;
                connected   = true;
                send({ type: 'connected', sessionId: crypto.randomBytes(8).toString('hex') });

                stream.on('data', (chunk) => {
                  send({ type: 'data', data: chunk.toString('base64') });
                });
                stream.stderr?.on('data', (chunk) => {
                  send({ type: 'data', data: Buffer.from(chunk).toString('base64') });
                });
                stream.on('close', () => {
                  send({ type: 'disconnected', message: 'Remote session closed.' });
                  cleanup();
                });
              }
            );
          });

          sshConn.on('error', (err) => {
            send({ type: 'error', message: `SSH: ${err.message}` });
            cleanup();
          });

          sshConn.on('keyboard-interactive', (_name, _instr, _lang, prompts, finish) => {
            finish(prompts.map(() => password));
          });

          send({ type: 'status', message: `Connecting to ${username}@${host}:${sshPort}…` });

          try {
            sshConn.connect({
              host,
              port:              sshPort,
              username,
              password,
              tryKeyboard:       true,
              readyTimeout:      SSH_TIMEOUT,
              keepaliveInterval: KEEPALIVE_MS,
            });
          } catch (err) {
            send({ type: 'error', message: `Init error: ${err.message}` });
            cleanup();
          }
          break;
        }

        case 'data': {
          if (shellStream && connected) {
            try { shellStream.write(msg.data); }
            catch { send({ type: 'error', message: 'Write failed.' }); }
          }
          break;
        }

        case 'resize': {
          if (shellStream && connected) {
            const r = Math.max(1, parseInt(msg.rows, 10) || 24);
            const c = Math.max(1, parseInt(msg.cols, 10) || 80);
            try { shellStream.setWindow(r, c, 0, 0); } catch {}
          }
          break;
        }

        case 'disconnect': {
          send({ type: 'disconnected', message: 'Disconnected.' });
          cleanup();
          break;
        }

        case 'ping': {
          send({ type: 'pong' });
          break;
        }
      }
    });

    ws.on('close',  cleanup);
    ws.on('error', () => cleanup());
  });
}

attachBridge(wssSecure);
attachBridge(wssPlain);

// ─── mDNS Advertisement ───────────────────────────────────────────────────────

let bonjour    = null;
let mdnsRecord = null;

function startMdns() {
  try {
    bonjour    = new Bonjour();
    mdnsRecord = bonjour.publish({
      name: `CyberShell (${MDNS_NAME})`,
      type: 'https',
      port: PORT,
      host: MDNS_HOST,
      txt:  { path: '/', secure: 'true', version: '1.0' },
    });
    return true;
  } catch (err) {
    console.warn(`[mDNS] Could not start: ${err.message}`);
    return false;
  }
}

function stopMdns(cb) {
  if (!bonjour) return cb?.();
  bonjour.unpublishAll(() => {
    try { bonjour.destroy(); } catch {}
    bonjour = null; mdnsRecord = null;
    cb?.();
  });
}

// ─── Graceful Shutdown ────────────────────────────────────────────────────────

function shutdown(signal) {
  console.log(`\n[server] ${signal} received — shutting down…`);
  stopMdns(() => {
    let closed = 0;
    const tryExit = () => { if (++closed === 2) process.exit(0); };
    httpsServer.close(tryExit);
    httpServer.close(tryExit);
    setTimeout(() => process.exit(0), 3_000).unref();
  });
}

process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// ─── Start ────────────────────────────────────────────────────────────────────

httpsServer.listen(PORT, '0.0.0.0', () => {
  httpServer.listen(HTTP_PORT, '0.0.0.0', () => {

    const ifaces = os.networkInterfaces();
    const networkIPs = [];
    for (const list of Object.values(ifaces)) {
      for (const addr of list) {
        if (addr.family === 'IPv4' && !addr.internal) networkIPs.push(addr.address);
      }
    }

    const red    = '\x1b[31m';
    const yellow = '\x1b[33m';
    const cyan   = '\x1b[36m';
    const green  = '\x1b[32m';
    const dim    = '\x1b[90m';
    const reset  = '\x1b[0m';
    const bold   = '\x1b[1m';

    console.log(`\n${red}${bold}`);
    console.log('  ██████╗██╗   ██╗██████╗ ███████╗██████╗ ███████╗██╗  ██╗███████╗██╗     ██╗     ');
    console.log('  ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔════╝██║  ██║██╔════╝██║     ██║     ');
    console.log('  ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝███████╗███████║█████╗  ██║     ██║     ');
    console.log('  ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗╚════██║██╔══██║██╔══╝  ██║     ██║     ');
    console.log('  ╚██████╗   ██║   ██████╔╝███████╗██║  ██║███████║██║  ██║███████╗███████╗███████╗');
    console.log(`   ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝${reset}`);
    console.log(`${red}  ─────────────────── WEB SSH GATEWAY ───────────────────${reset}\n`);

    console.log(`${yellow}  ► Local HTTPS  ${reset}https://localhost:${PORT}`);
    networkIPs.forEach(ip => {
      console.log(`${yellow}  ► Network      ${reset}https://${ip}:${PORT}`);
    });

    const mdnsOk = startMdns();
    if (mdnsOk) {
      console.log(`${cyan}  ► mDNS         ${reset}https://${MDNS_HOST}:${PORT}  ${dim}(LAN devices)${reset}`);
    }

    console.log('');
    console.log(`${green}  ► Cloudflare   ${reset}http://localhost:${HTTP_PORT}  ${dim}(use this port with cloudflared)${reset}`);
    console.log('');
    console.log(`${green}${bold}  Share with a friend (one-time tunnel):${reset}`);
    console.log(`${green}  cloudflared tunnel --url http://localhost:${HTTP_PORT}${reset}`);
    console.log(`${dim}  → cloudflared prints a https://*.trycloudflare.com URL — send that to them.${reset}`);
    console.log(`${dim}  → Install cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/${reset}`);

    console.log(`\n${dim}  Self-signed cert for local HTTPS: import ./certs/server.cert into your OS/browser to silence the warning.`);
    if (mdnsOk) {
      console.log(`  mDNS hostname: ${MDNS_HOST}  (override: MDNS_NAME=mybox node server.js)`);
    }
    console.log(reset);
  });
});
