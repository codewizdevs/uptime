'use strict';

// Bandwidth probe via the official Ookla Speedtest CLI (`speedtest`).
// https://www.speedtest.net/apps/cli
//
// We shell out rather than reimplementing the protocol: the CLI picks a
// nearby server, runs the download/upload phases and prints one JSON object.
// The binary must be installed on the host (or named in SPEEDTEST_PATH); a
// missing binary is reported as a normal check failure, not a crash.

const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const IS_WINDOWS = os.platform() === 'win32';

function findBinary() {
  const candidates = IS_WINDOWS
    ? [
        process.env.SPEEDTEST_PATH,
        path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Ookla', 'Speedtest', 'speedtest.exe'),
        path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Ookla', 'Speedtest', 'speedtest.exe'),
        process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Microsoft', 'WinGet', 'Links', 'speedtest.exe') : null,
        'speedtest.exe',
      ]
    : [
        process.env.SPEEDTEST_PATH,
        '/usr/local/bin/speedtest',
        '/usr/bin/speedtest',
        '/opt/homebrew/bin/speedtest',
        'speedtest',
      ];

  for (const p of candidates) {
    if (!p) continue;
    if (p.includes('/') || p.includes('\\')) {
      try {
        fs.accessSync(p, fs.constants.X_OK);
        return p;
      } catch { /* try the next candidate */ }
    } else {
      return p; // bare name: let PATH lookup decide at exec time
    }
  }
  return IS_WINDOWS ? 'speedtest.exe' : 'speedtest';
}

const SPEEDTEST_BIN = findBinary();

// Ookla reports bandwidth in bytes/second; monitors store decimal Mbps.
function bytesPerSecToMbps(bytesPerSec) {
  const n = Number(bytesPerSec);
  if (!Number.isFinite(n) || n < 0) return null;
  return Number(((n * 8) / 1_000_000).toFixed(2));
}

function failure(errorMessage, extra = {}) {
  return { ok: false, pingMs: null, downloadMbps: null, uploadMbps: null, serverName: null, errorMessage, ...extra };
}

// Runs one speedtest. Resolves (never rejects) with:
//   { ok, pingMs, downloadMbps, uploadMbps, serverName, errorMessage }
function run({ timeoutMs = 60000, serverId = null } = {}) {
  return new Promise((resolve) => {
    const args = ['--accept-license', '--accept-gdpr', '--format=json', '--progress=no'];
    if (serverId) args.push('--server-id', String(serverId));

    execFile(
      SPEEDTEST_BIN,
      args,
      { timeout: Math.max(10000, timeoutMs), maxBuffer: 4 * 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          if (err.code === 'ENOENT') {
            return resolve(failure('speedtest: Ookla CLI not found (install it or set SPEEDTEST_PATH)'));
          }
          if (err.killed) {
            return resolve(failure(`speedtest: timed out after ${Math.round(timeoutMs / 1000)}s`));
          }
          const line = String(stderr || err.message || 'failed').trim().split('\n')[0];
          return resolve(failure(`speedtest: ${line}`));
        }

        let data;
        try {
          data = JSON.parse(String(stdout || '').trim());
        } catch (parseErr) {
          return resolve(failure(`speedtest: invalid JSON output (${parseErr.message})`));
        }

        const pingMs = data.ping && data.ping.latency != null ? Number(Number(data.ping.latency).toFixed(2)) : null;
        const downloadMbps = bytesPerSecToMbps(data.download && data.download.bandwidth);
        const uploadMbps = bytesPerSecToMbps(data.upload && data.upload.bandwidth);
        const serverName = data.server && data.server.name
          ? `${data.server.name}${data.server.location ? ` (${data.server.location})` : ''}`
          : null;

        if (downloadMbps == null || uploadMbps == null) {
          return resolve(failure('speedtest: incomplete Ookla JSON output', { pingMs, serverName }));
        }
        resolve({ ok: true, pingMs, downloadMbps, uploadMbps, serverName, errorMessage: null });
      }
    );
  });
}

module.exports = { run, findBinary, bytesPerSecToMbps };
