'use strict';

// Network target policy for probes.
//
// Monitors are created by editors as well as admins, so a monitor's target is
// semi-trusted input. Without a guard, an editor can point an HTTP, TCP, ping
// or cert monitor at loopback, the LAN, or a cloud metadata service and read
// the answer back through the check result (SSRF). Two layers:
//
//   1. Cloud metadata endpoints are refused for everyone, always.
//   2. Private, loopback, link-local and multicast addresses are refused when
//      the policy for the monitor is "public only". That is the case for
//      monitors owned by non-admin users, and for every monitor when
//      PROBE_ALLOW_PRIVATE_TARGETS=false.
//
// The guard is applied at connect time through a custom `lookup`, so every
// redirect hop and every DNS answer is checked, not just the hostname typed
// into the form (DNS rebinding).

const dns = require('dns');
const net = require('net');
const config = require('../config');

// Hostnames / addresses of cloud metadata services. Refused unconditionally.
const METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
  '100.100.100.200',       // Alibaba Cloud
  'fd00:ec2::254',         // AWS IPv6
  '[fd00:ec2::254]',
]);

function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

function inCidr4(ip, cidr) {
  const [base, bits] = cidr.split('/');
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  if (a == null || b == null) return false;
  const mask = bits === '0' ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

const PRIVATE_V4 = [
  '0.0.0.0/8',        // "this" network
  '10.0.0.0/8',       // RFC 1918
  '100.64.0.0/10',    // CGNAT (also Alibaba metadata)
  '127.0.0.0/8',      // loopback
  '169.254.0.0/16',   // link-local (also AWS/GCP/Azure metadata)
  '172.16.0.0/12',    // RFC 1918
  '192.0.0.0/24',     // IETF protocol assignments
  '192.0.2.0/24',     // TEST-NET-1
  '192.168.0.0/16',   // RFC 1918
  '198.18.0.0/15',    // benchmarking
  '198.51.100.0/24',  // TEST-NET-2
  '203.0.113.0/24',   // TEST-NET-3
  '224.0.0.0/4',      // multicast
  '240.0.0.0/4',      // reserved + broadcast
];

// Expand an IPv6 address into 8 hextets (numbers). Returns null if invalid.
function parseIpv6(ip) {
  let s = ip.toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  // Embedded IPv4 tail (::ffff:1.2.3.4)
  const v4tail = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4tail) {
    const n = ipv4ToInt(v4tail[2]);
    if (n == null) return null;
    s = `${v4tail[1]}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  const parts = [...head, ...new Array(fill).fill('0'), ...tail];
  if (parts.length !== 8) return null;
  const out = [];
  for (const h of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    out.push(parseInt(h, 16));
  }
  return out;
}

// 'public' | 'private' | 'invalid'
function classifyAddress(ip) {
  const s = String(ip || '').trim();
  if (net.isIPv4(s)) {
    return PRIVATE_V4.some((c) => inCidr4(s, c)) ? 'private' : 'public';
  }
  const h = parseIpv6(s);
  if (!h) return 'invalid';
  const all0 = h.every((x) => x === 0);
  if (all0) return 'private';                                   // ::
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return 'private'; // ::1
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    // IPv4-mapped: classify the embedded IPv4.
    const v4 = `${h[6] >> 8}.${h[6] & 0xff}.${h[7] >> 8}.${h[7] & 0xff}`;
    return classifyAddress(v4);
  }
  if ((h[0] & 0xfe00) === 0xfc00) return 'private';             // fc00::/7 ULA
  if ((h[0] & 0xffc0) === 0xfe80) return 'private';             // fe80::/10 link-local
  if ((h[0] & 0xff00) === 0xff00) return 'private';             // ff00::/8 multicast
  if (h[0] === 0x2001 && h[1] === 0x0db8) return 'private';     // documentation
  return 'public';
}

function stripBrackets(host) {
  const s = String(host || '').trim().toLowerCase();
  return s.startsWith('[') && s.endsWith(']') ? s.slice(1, -1) : s;
}

function isMetadataHost(host) {
  const s = stripBrackets(host);
  return METADATA_HOSTS.has(s) || METADATA_HOSTS.has(`[${s}]`);
}

function describe(host, ip) {
  return ip && ip !== host ? `${host} (${ip})` : host;
}

// Throws a descriptive Error when `ip` may not be contacted under `policy`.
function assertAddressAllowed(host, ip, policy) {
  if (isMetadataHost(host) || isMetadataHost(ip)) {
    throw new Error(`target ${describe(host, ip)} is a cloud metadata service and is never probed`);
  }
  if (policy.allowPrivate) return;
  const cls = classifyAddress(ip);
  if (cls === 'invalid') throw new Error(`target ${describe(host, ip)} is not a valid address`);
  if (cls === 'private') {
    throw new Error(`target ${describe(host, ip)} is a private or local address; this monitor may only probe public hosts`);
  }
}

// Resolve `host` and check every answer. Returns the list of allowed
// addresses (all of them, when the policy permits; otherwise all must pass).
async function resolveAllowed(host, policy) {
  const h = stripBrackets(host);
  if (isMetadataHost(h)) assertAddressAllowed(h, h, policy);
  if (net.isIP(h)) {
    assertAddressAllowed(h, h, policy);
    return [{ address: h, family: net.isIPv6(h) ? 6 : 4 }];
  }
  const answers = await dns.promises.lookup(h, { all: true, verbatim: true });
  if (!answers.length) throw new Error(`target ${h} did not resolve`);
  for (const a of answers) assertAddressAllowed(h, a.address, policy);
  return answers;
}

// A `lookup` function for net.connect / tls.connect / undici's connector
// that refuses disallowed answers. Signature matches dns.lookup.
function makeLookup(policy) {
  return function guardedLookup(hostname, options, callback) {
    if (typeof options === 'function') { callback = options; options = {}; }
    const opts = typeof options === 'number' ? { family: options } : (options || {});
    resolveAllowed(hostname, policy).then((answers) => {
      let list = answers;
      if (opts.family === 4 || opts.family === 6) list = list.filter((a) => a.family === opts.family);
      if (!list.length) return callback(new Error(`target ${hostname} has no address of the requested family`));
      if (opts.all) return callback(null, list);
      callback(null, list[0].address, list[0].family);
    }, (err) => {
      err.code = err.code || 'EPROBEPOLICY';
      callback(err);
    });
  };
}

// Policy for a site row. monitor.loadSite attaches `owner_role` for owned
// monitors; a missing role (unowned = admin-only) means admin.
function policyFor(site) {
  const globalAllow = config.probe.allowPrivateTargets;
  const ownerIsAdmin = !site || site.owner_user_id == null || site.owner_role === 'admin';
  return { allowPrivate: globalAllow && ownerIsAdmin };
}

const PUBLIC_ONLY = Object.freeze({ allowPrivate: false });
const ALLOW_ALL = Object.freeze({ allowPrivate: true });

module.exports = {
  classifyAddress,
  isMetadataHost,
  assertAddressAllowed,
  resolveAllowed,
  makeLookup,
  policyFor,
  PUBLIC_ONLY,
  ALLOW_ALL,
};
