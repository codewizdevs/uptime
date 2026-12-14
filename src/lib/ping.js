'use strict';

// ICMP ping by shelling out to the OS ping binary. We don't use raw sockets
// because that requires CAP_NET_RAW (or admin rights) on most systems. The
// OS ping binary is widely available and usually runs unprivileged via
// setuid or net.ipv4.ping_group_range. Supports Linux (iputils / BusyBox),
// macOS / BSD, and Windows.

const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');

// On Linux/iputils and BusyBox, `-W` is a per-reply timeout in SECONDS. On
// BSD/macOS, `-W` is in MILLISECONDS (and `-t` is the overall deadline in
// seconds). Windows ping.exe uses `-n` for the count and `-w` for a per-reply
// timeout in milliseconds. Pick the right flag/units per platform so probes
// don't time out instantly on macOS or fail to parse on Windows.
const PLATFORM = os.platform();
const IS_WINDOWS = PLATFORM === 'win32';
const IS_BSD = PLATFORM === 'darwin' || PLATFORM === 'freebsd' || PLATFORM === 'openbsd' || PLATFORM === 'netbsd';

const PING_BINARIES = IS_WINDOWS
  ? [
      process.env.SystemRoot ? `${process.env.SystemRoot}\\System32\\ping.exe` : null,
      'C:\\Windows\\System32\\ping.exe',
      'ping.exe',
      'ping',
    ].filter(Boolean)
  : ['/usr/bin/ping', '/bin/ping', 'ping'];

function resolveBinary() {
  // Try absolute paths first, then fall back to PATH lookup.
  for (const p of PING_BINARIES) {
    if (p.includes('/') || p.includes('\\')) {
      try {
        fs.accessSync(p);
        return p;
      } catch { /* keep looking */ }
    }
  }
  return IS_WINDOWS ? 'ping.exe' : 'ping';
}

const PING_BIN = resolveBinary();

// Output parsers for POSIX (iputils, BusyBox, macOS/BSD) and Windows ping.exe.
const RX_LOSS_POSIX = /(\d+(?:\.\d+)?)%\s*packet\s*loss/i;
const RX_LOSS_WIN = /\((\d+(?:\.\d+)?)%\s*loss\)/i;
const RX_RTT_LINE = /(?:rtt|round-trip)\s+min\/avg\/max(?:\/(?:mdev|stddev))?\s*=\s*([0-9.]+)\/([0-9.]+)\/([0-9.]+)/i;
const RX_TIME_POSIX = /time[=<]\s*([0-9.]+)\s*ms/i;
const RX_TIME_WIN = /time[=<]\s*(\d+)\s*ms/gi;
const RX_AVG_WIN = /Average\s*=\s*(\d+)\s*ms/i;

function buildArgs(host, count, timeoutSec) {
  if (IS_WINDOWS) {
    const waitMs = Math.max(100, timeoutSec * 1000);
    return ['-n', String(count), '-w', String(waitMs), host];
  }
  const waitFlag = IS_BSD
    ? ['-W', String(timeoutSec * 1000)] // BSD/macOS: per-reply wait in ms
    : ['-W', String(timeoutSec)];       // Linux/BusyBox: per-reply wait in seconds
  return ['-n', '-c', String(count), ...waitFlag, host];
}

// Returns the parsed loss percentage, or null when no summary line was found.
function parseLoss(text) {
  const win = text.match(RX_LOSS_WIN);
  if (win) return Number(win[1]);
  const posix = text.match(RX_LOSS_POSIX);
  if (posix) return Number(posix[1]);
  return null;
}

function parseAvgMs(text) {
  const rtt = text.match(RX_RTT_LINE);
  if (rtt) return Number(rtt[2]);
  const winAvg = text.match(RX_AVG_WIN);
  if (winAvg) return Number(winAvg[1]);
  if (IS_WINDOWS) {
    const times = [...text.matchAll(RX_TIME_WIN)].map((m) => Number(m[1]));
    if (times.length) return times.reduce((a, b) => a + b, 0) / times.length;
  }
  const single = text.match(RX_TIME_POSIX);
  if (single) return Number(single[1]);
  return null;
}

function inspect(host, options = {}) {
  return new Promise((resolve) => {
    const timeoutSec = Math.max(1, Math.ceil((options.timeoutMs || 5000) / 1000));
    const count = Math.max(1, Math.min(10, options.count || 1));
    const args = buildArgs(host, count, timeoutSec);

    execFile(PING_BIN, args, { timeout: timeoutSec * 1000 * (count + 1) + 2000 }, (err, stdout, stderr) => {
      const text = `${stdout || ''}\n${stderr || ''}`;
      const parsedLoss = parseLoss(text);
      // Only trust a parsed loss figure; if the line is missing fall back to
      // the process exit code rather than assuming 100% loss (which would turn
      // a successful-but-unparseable ping into a false DOWN).
      const lossPct = parsedLoss != null ? parsedLoss : (err ? 100 : 0);
      const avgMs = parseAvgMs(text);

      if (err && (parsedLoss != null ? lossPct >= 100 : true)) {
        const msg = (err.code === 'ENOENT')
          ? 'ping: binary not found on host'
          : `ping: ${err.message?.split('\n')[0] || 'failed'}`;
        return resolve({ ok: false, responseTimeMs: null, errorMessage: msg, lossPct });
      }

      if (lossPct >= 100) {
        return resolve({
          ok: false,
          responseTimeMs: null,
          errorMessage: `ping: 100% packet loss (${count} sent)`,
          lossPct,
        });
      }

      resolve({
        ok: true,
        responseTimeMs: avgMs != null ? Math.round(avgMs) : null,
        errorMessage: lossPct > 0 ? `ping: ${lossPct}% packet loss` : null,
        lossPct,
      });
    });
  });
}

module.exports = { inspect };
