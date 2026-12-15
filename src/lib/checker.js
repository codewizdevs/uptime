'use strict';

const zlib = require('zlib');
const { promisify } = require('util');
const { Agent, request } = require('undici');
const cf = require('./cloudflare');
const cert = require('./cert');
const tcpProbe = require('./tcp');
const pingProbe = require('./ping');
const dnsProbe = require('./dnscheck');
const whois = require('./whois');
const speedtest = require('./speedtest');
const netguard = require('./netguard');
const config = require('../config');
const logger = require('../logger');
const vm = require('vm');

const gunzipAsync = promisify(zlib.gunzip);
const inflateAsync = promisify(zlib.inflate);
const inflateRawAsync = promisify(zlib.inflateRaw);
const brotliAsync = promisify(zlib.brotliDecompress);

// Decode HTTP response bytes per Content-Encoding so body assertions and
// JSON parsing work against the actual payload, not raw compressed bytes.
// Decompressed output is capped (4x the read cap) so a small compressed
// body cannot expand into gigabytes: zlib stops with a RangeError, which we
// treat as "undecodable" rather than letting it take the process down.
function decodeLimit() {
  return config.probe.maxBodyBytes * 4;
}

async function decodeBody(buf, contentEncoding) {
  if (!buf || !buf.length) return '';
  if (!contentEncoding) return buf.toString('utf8');
  const layers = String(contentEncoding).toLowerCase().split(',')
    .map((s) => s.trim()).filter(Boolean);
  const zopts = { maxOutputLength: decodeLimit() };
  let cur = buf;
  for (let i = layers.length - 1; i >= 0; i--) {
    const enc = layers[i];
    try {
      if (enc === 'gzip' || enc === 'x-gzip') cur = await gunzipAsync(cur, zopts);
      else if (enc === 'br') cur = await brotliAsync(cur, zopts);
      else if (enc === 'deflate') {
        try { cur = await inflateAsync(cur, zopts); }
        catch { cur = await inflateRawAsync(cur, zopts); }
      } else if (enc === 'identity') {
        // no-op
      } else {
        return cur.toString('utf8');
      }
    } catch {
      return cur.toString('utf8');
    }
  }
  return cur.toString('utf8');
}

// Dispatchers are cached per (skip-tls, allow-private) tuple. The connector's
// `lookup` is the network guard: every DNS answer, on every hop, is checked
// against the monitor's policy before a socket is opened.
const agents = new Map();
function agentFor({ rejectUnauthorized, policy }) {
  const key = `${rejectUnauthorized ? 'strict' : 'relaxed'}:${policy.allowPrivate ? 'any' : 'public'}`;
  let a = agents.get(key);
  if (!a) {
    a = new Agent({
      keepAliveTimeout: 30_000,
      keepAliveMaxTimeout: 60_000,
      connections: rejectUnauthorized ? 32 : 16,
      pipelining: 1,
      connect: { rejectUnauthorized, lookup: netguard.makeLookup(policy) },
    });
    agents.set(key, a);
  }
  return a;
}
const sharedAgent = agentFor({ rejectUnauthorized: true, policy: netguard.ALLOW_ALL });

// A user-supplied pattern can backtrack catastrophically and freeze the
// event loop for every monitor. Run it inside a vm context with a wall-clock
// limit; V8 honours the interruption inside RegExp execution.
const REGEX_TIMEOUT_MS = 2000;
function regexTestWithTimeout(re, text, timeoutMs) {
  const ctx = vm.createContext({ re, text });
  try {
    return !!vm.runInContext('re.test(text)', ctx, { timeout: timeoutMs });
  } catch (err) {
    if (/Script execution timed out/i.test(String(err && err.message))) {
      throw new Error(`regex timed out after ${timeoutMs}ms (pattern too expensive)`);
    }
    throw err;
  }
}

function parseExpectedStatus(raw) {
  if (!raw) return [200];
  return String(raw)
    .split(',')
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n));
}

function getJsonPath(obj, dotPath) {
  if (!dotPath) return undefined;
  const parts = String(dotPath).split('.');
  let cur = obj;
  for (const p of parts) {
    if (cur == null) return undefined;
    const arr = /^\[(\d+)\]$/.exec(p);
    if (arr) {
      cur = cur[parseInt(arr[1], 10)];
      continue;
    }
    const m = /^(.+?)\[(\d+)\]$/.exec(p);
    if (m) {
      cur = cur?.[m[1]]?.[parseInt(m[2], 10)];
      continue;
    }
    cur = cur[p];
  }
  return cur;
}

function buildHeaders(site) {
  const headers = {
    'User-Agent': cf.pickUserAgent(site.id),
    ...cf.DEFAULT_BROWSER_HEADERS,
  };
  if (site.request_headers) {
    let extra = site.request_headers;
    if (typeof extra === 'string') {
      try {
        extra = JSON.parse(extra);
      } catch {
        extra = null;
      }
    }
    if (extra && typeof extra === 'object') {
      for (const [k, v] of Object.entries(extra)) headers[k] = String(v);
    }
  }
  // Per-monitor auth — explicit fields beat any Authorization in request_headers.
  if (site.auth_type === 'basic' && site.auth_username != null) {
    const user = String(site.auth_username || '');
    const pass = String(site.auth_password || '');
    headers.Authorization = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
  } else if (site.auth_type === 'bearer' && site.auth_token) {
    headers.Authorization = `Bearer ${String(site.auth_token).trim()}`;
  }
  return headers;
}

function dispatcherFor(site) {
  return agentFor({ rejectUnauthorized: !site.skip_tls_verify, policy: netguard.policyFor(site) });
}

function pickRequestBody(site) {
  const m = (site.method || 'GET').toUpperCase();
  if (m === 'GET' || m === 'HEAD') return { body: null, contentType: null };
  const body = site.request_body;
  if (body == null || body === '') return { body: null, contentType: null };
  const t = (site.request_body_type || 'text').toLowerCase();
  let contentType = null;
  if (t === 'json') contentType = 'application/json';
  else if (t === 'form') contentType = 'application/x-www-form-urlencoded';
  else if (t === 'text') contentType = 'text/plain; charset=utf-8';
  return { body: String(body), contentType };
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// Read at most `limit` bytes of a response body. Anything beyond is
// discarded and the result is flagged truncated, so assertions still run on
// the head of a huge body instead of the probe buffering all of it.
async function readBodyCapped(body, limit) {
  const chunks = [];
  let total = 0;
  let truncated = false;
  for await (const chunk of body) {
    if (truncated) continue; // keep draining so the socket is reusable
    if (total + chunk.length > limit) {
      chunks.push(chunk.subarray(0, Math.max(0, limit - total)));
      total = limit;
      truncated = true;
      continue;
    }
    chunks.push(chunk);
    total += chunk.length;
  }
  return { buf: Buffer.concat(chunks), truncated };
}

// Redirects are followed here rather than by undici so that each hop goes
// through the same host policy as the first request (a public URL that
// redirects to an internal address is refused), credentials are dropped when
// the host changes, and the hop limit is explicit.
async function fetchWithTiming({ method, url, headers, timeoutMs, body: requestBody, maxRedirections, dispatcher, policy }) {
  const start = process.hrtime.bigint();
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error('timeout')), timeoutMs);
  const hops = Number.isFinite(maxRedirections) ? maxRedirections : 5;
  const pol = policy || netguard.ALLOW_ALL;
  try {
    let currentUrl = new URL(url);
    let currentMethod = method;
    let currentHeaders = { ...headers };
    let currentBody = requestBody;
    let res;
    for (let hop = 0; ; hop++) {
      await netguard.resolveAllowed(currentUrl.hostname, pol);
      const opts = {
        method: currentMethod,
        headers: currentHeaders,
        dispatcher: dispatcher || sharedAgent,
        signal: ac.signal,
        maxRedirections: 0,
        headersTimeout: timeoutMs,
        bodyTimeout: timeoutMs,
      };
      if (currentBody != null && currentBody !== '' && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
        opts.body = currentBody;
      }
      res = await request(currentUrl.href, opts);
      const location = res.headers.location;
      if (!REDIRECT_STATUSES.has(res.statusCode) || !location || hop >= hops) break;
      res.body.resume();
      const next = new URL(Array.isArray(location) ? location[0] : location, currentUrl);
      if (!/^https?:$/.test(next.protocol)) throw new Error(`redirect to unsupported scheme ${next.protocol}`);
      if (next.host !== currentUrl.host) {
        delete currentHeaders.Authorization;
        delete currentHeaders.authorization;
        delete currentHeaders.Cookie;
        delete currentHeaders.cookie;
      }
      if (res.statusCode === 303 || ((res.statusCode === 301 || res.statusCode === 302) && currentMethod === 'POST')) {
        currentMethod = 'GET';
        currentBody = null;
        delete currentHeaders['Content-Type'];
        delete currentHeaders['content-type'];
      }
      currentUrl = next;
    }
    const headersObj = {};
    for (const [k, v] of Object.entries(res.headers)) {
      headersObj[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
    }
    let body = '';
    let truncated = false;
    if (currentMethod !== 'HEAD') {
      const read = await readBodyCapped(res.body, config.probe.maxBodyBytes);
      truncated = read.truncated;
      body = await decodeBody(read.buf, headersObj['content-encoding']);
    } else {
      res.body.resume();
    }
    const ns = process.hrtime.bigint() - start;
    return {
      status: res.statusCode,
      headers: headersObj,
      body,
      truncated,
      finalUrl: currentUrl.href,
      responseTimeMs: Number(ns / 1_000_000n),
    };
  } finally {
    clearTimeout(timer);
  }
}

// Run a TLS handshake against the URL's host:port (best-effort, swallowing
// errors) and return summarized cert info. We intentionally pass
// rejectUnauthorized=false here so we can still surface info about an
// expired or self-signed cert.
async function captureCertSideChannel(site) {
  try {
    if (!site || !site.url || !/^https:\/\//i.test(site.url)) return null;
    const info = await cert.inspect(site.url, { timeoutMs: 4000, rejectUnauthorized: false, lookup: netguard.makeLookup(netguard.policyFor(site)) });
    return info?.cert || null;
  } catch (err) {
    logger.trace({ err, siteId: site?.id }, 'cert.side_channel_failed');
    return null;
  }
}

// Cert-only monitor: just open a TLS handshake and assert validity.
// Configurable host/port via cert_host / cert_port; falls back to URL.
async function runCertCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'cert' });
  const target = (site.cert_host && site.cert_port)
    ? `${site.cert_host}:${site.cert_port}`
    : (site.cert_host || site.url || '');
  if (!target) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'no host configured', challenged: false, cert: null };
  }
  const start = process.hrtime.bigint();
  try {
    const info = await cert.inspect(target, {
      timeoutMs: Math.max(2000, site.timeout_ms || 10000),
      // Handshake without rejecting so an expired or untrusted cert is still
      // inspected (and its details recorded); validity is judged below.
      rejectUnauthorized: false,
      lookup: netguard.makeLookup(netguard.policyFor(site)),
    });
    const ms = Number((process.hrtime.bigint() - start) / 1_000_000n);
    const c = info.cert;
    if (!c) {
      return { isUp: 0, statusCode: null, responseTimeMs: ms, errorMessage: 'no cert returned', challenged: false, cert: null };
    }
    // A chain the system does not trust (self-signed, wrong host, unknown
    // CA) is a failure unless the monitor opts out with skip_tls_verify.
    if (!info.authorized && !site.skip_tls_verify) {
      return {
        isUp: 0, statusCode: null, responseTimeMs: ms,
        errorMessage: `tls: certificate not trusted (${info.authorization_error || 'unknown reason'})`,
        challenged: false, cert: c,
      };
    }
    if (c.days_remaining == null) {
      return { isUp: 0, statusCode: null, responseTimeMs: ms, errorMessage: 'cert missing valid_to', challenged: false, cert: c };
    }
    if (c.days_remaining < 0) {
      return { isUp: 0, statusCode: null, responseTimeMs: ms, errorMessage: `cert expired ${-c.days_remaining} days ago`, challenged: false, cert: c };
    }
    return { isUp: 1, statusCode: null, responseTimeMs: ms, errorMessage: null, challenged: false, cert: c };
  } catch (err) {
    const ms = Number((process.hrtime.bigint() - start) / 1_000_000n);
    log.debug({ err: err?.message }, 'cert.check_failed');
    return { isUp: 0, statusCode: null, responseTimeMs: ms, errorMessage: `tls: ${err?.message || err}`, challenged: false, cert: null };
  }
}

async function runTcpCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'tcp' });
  const host = (site.tcp_host || '').trim();
  const port = Number(site.tcp_port);
  if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'tcp: no host/port configured', challenged: false };
  }
  const policy = netguard.policyFor(site);
  try {
    await netguard.resolveAllowed(host, policy);
  } catch (err) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: `tcp: ${err.message}`, challenged: false };
  }
  const res = await tcpProbe.inspect(host, port, {
    timeoutMs: Math.max(1000, site.timeout_ms || 5000),
    expectBanner: site.expected_string || '',
    lookup: netguard.makeLookup(policy),
  });
  log.trace({ host, port, ok: res.ok, ms: res.responseTimeMs }, 'tcp.check_done');
  return {
    isUp: res.ok ? 1 : 0,
    statusCode: null,
    responseTimeMs: res.responseTimeMs,
    errorMessage: res.errorMessage,
    challenged: false,
  };
}

async function runPingCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'ping' });
  const host = (site.ping_host || site.tcp_host || '').trim();
  if (!host) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'ping: no host configured', challenged: false };
  }
  // The host becomes a ping argv element; never let it look like a flag.
  if (!/^[a-z0-9]/i.test(host.replace(/^\[/, '')) || /[\s"'`$]/.test(host)) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'ping: invalid host', challenged: false };
  }
  try {
    await netguard.resolveAllowed(host, netguard.policyFor(site));
  } catch (err) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: `ping: ${err.message}`, challenged: false };
  }
  const res = await pingProbe.inspect(host, {
    timeoutMs: Math.max(1000, site.timeout_ms || 5000),
    count: Math.max(1, Math.min(10, site.ping_count || 1)),
  });
  log.trace({ host, ok: res.ok, ms: res.responseTimeMs, lossPct: res.lossPct }, 'ping.check_done');
  return {
    isUp: res.ok ? 1 : 0,
    statusCode: null,
    responseTimeMs: res.responseTimeMs,
    errorMessage: res.errorMessage,
    challenged: false,
  };
}

async function runDnsCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'dns' });
  const query = (site.dns_query || '').trim();
  if (!query) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'dns: no query configured', challenged: false };
  }
  const res = await dnsProbe.inspect(query, {
    timeoutMs: Math.max(1000, site.timeout_ms || 5000),
    recordType: site.dns_record_type || 'A',
    resolver: site.dns_resolver || '',
    expected: site.dns_expected || '',
  });
  log.trace({ query, ok: res.ok, records: res.records?.length }, 'dns.check_done');
  return {
    isUp: res.ok ? 1 : 0,
    statusCode: null,
    responseTimeMs: res.responseTimeMs,
    errorMessage: res.errorMessage,
    challenged: false,
  };
}

// Bandwidth monitor (Ookla Speedtest CLI). The check is UP when the run
// succeeds and both directions meet the configured minimums (0 = no minimum).
// Measured throughput is stored on the check row (download_mbps / upload_mbps)
// and the Ookla ping latency becomes response_time_ms.
async function runSpeedtestCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'speedtest' });
  const timeoutMs = Math.max(15000, site.timeout_ms || 60000);
  const res = await speedtest.run({ timeoutMs, serverId: site.speedtest_server_id || null });
  log.trace(
    { ok: res.ok, pingMs: res.pingMs, downloadMbps: res.downloadMbps, uploadMbps: res.uploadMbps, server: res.serverName },
    'speedtest.check_done'
  );

  if (!res.ok) {
    return {
      isUp: 0,
      statusCode: null,
      responseTimeMs: res.pingMs != null ? Math.round(res.pingMs) : null,
      errorMessage: res.errorMessage,
      challenged: false,
      downloadMbps: null,
      uploadMbps: null,
    };
  }

  const minDown = Number(site.min_download_mbps || 0);
  const minUp = Number(site.min_upload_mbps || 0);
  const problems = [];
  if (minDown > 0 && res.downloadMbps < minDown) problems.push(`download ${res.downloadMbps} Mbps < ${minDown} Mbps`);
  if (minUp > 0 && res.uploadMbps < minUp) problems.push(`upload ${res.uploadMbps} Mbps < ${minUp} Mbps`);

  return {
    isUp: problems.length ? 0 : 1,
    statusCode: null,
    responseTimeMs: res.pingMs != null ? Math.round(res.pingMs) : null,
    errorMessage: problems.length ? `speedtest below threshold: ${problems.join(', ')}` : null,
    challenged: false,
    downloadMbps: res.downloadMbps,
    uploadMbps: res.uploadMbps,
  };
}

// Domain expiry monitor (WHOIS / RDAP).
// State semantics (deliberately different from typical probes):
//   - lookup fails / unreachable     → isUp: null (inconclusive, not 'down')
//   - lookup succeeds, expiry parsed → isUp: 1 (up) or 0 if already expired
//   - lookup succeeds, expiry redacted by registry → isUp: null (unknown)
// The "domain expiring within warn_days" alert is fired by the monitor
// processResult path via persistDomainInfo, not here.
async function runDomainCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name, monitorType: 'domain' });
  const domain = (site.whois_domain || '').trim();
  if (!domain) {
    return { isUp: 0, statusCode: null, responseTimeMs: null, errorMessage: 'no domain configured', challenged: false, domain: null };
  }
  const timeoutMs = Math.max(3000, site.timeout_ms || 12000);
  try {
    const info = await whois.inspect(domain, { timeoutMs });
    log.trace({ domain, source: info.source, days: info.days_remaining }, 'whois.check_done');
    if (!info.ok) {
      // RDAP-authoritative "domain not found" → down (clear outage signal).
      return {
        isUp: 0,
        statusCode: null,
        responseTimeMs: info.response_time_ms || null,
        errorMessage: info.error || 'domain lookup failed',
        challenged: false,
        domain: null,
      };
    }
    if (info.days_remaining == null) {
      // Lookup worked, but registry redacted expiry — stay 'unknown', don't
      // overwrite stale-but-correct data, don't flip the user's monitor red.
      return {
        isUp: null,
        statusCode: null,
        responseTimeMs: info.response_time_ms,
        errorMessage: 'expiry not parseable from registry response',
        challenged: false,
        domain: info,
      };
    }
    if (info.days_remaining < 0) {
      return {
        isUp: 0,
        statusCode: null,
        responseTimeMs: info.response_time_ms,
        errorMessage: `domain expired ${-info.days_remaining} days ago`,
        challenged: false,
        domain: info,
      };
    }
    return {
      isUp: 1,
      statusCode: null,
      responseTimeMs: info.response_time_ms,
      errorMessage: null,
      challenged: false,
      domain: info,
    };
  } catch (err) {
    log.debug({ err: err.message }, 'whois.check_failed');
    // Network / DNS / registry-side problems are *not* the site's fault.
    // Keep state as 'unknown' (isUp: null) rather than marking the user's
    // monitor down on every registry hiccup.
    return {
      isUp: null,
      statusCode: null,
      responseTimeMs: null,
      errorMessage: `whois: ${err?.message || err}`,
      challenged: false,
      domain: null,
    };
  }
}

// Delay between the first failed probe and the double-verify retry. Short
// enough that the next scheduled tick isn't impacted (intervals start at
// 10s for HTTP) and long enough to let an upstream blip resolve.
const DOUBLE_VERIFY_DELAY_MS = 2000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Internal — runs exactly one probe pass for the given site. `runCheck`
// is the public entry point and may layer double-verify retries on top.
async function runSingleProbe(site) {
  if (site.monitor_type === 'cert') return runCertCheck(site);
  if (site.monitor_type === 'tcp') return runTcpCheck(site);
  if (site.monitor_type === 'ping') return runPingCheck(site);
  if (site.monitor_type === 'dns') return runDnsCheck(site);
  if (site.monitor_type === 'domain') return runDomainCheck(site);
  if (site.monitor_type === 'speedtest') return runSpeedtestCheck(site);
  return runActiveProbe(site);
}

async function runCheck(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name });
  const first = await runSingleProbe(site);

  // Double-verify rules:
  //   - only retry when explicitly enabled per-monitor
  //   - only retry on a *definite* failure (isUp === 0). Domain monitors
  //     return isUp:null for redacted/unknown registries; that's already
  //     graceful, no reason to retry.
  //   - never retry a Cloudflare challenge (it's already "inconclusive"
  //     and the cloudflare module has its own adaptive backoff path)
  if (!site.double_verify) return first;
  if (first.isUp !== 0) return first;
  if (first.challenged) return first;

  log.info({ firstError: first.errorMessage }, 'check.double_verify.retrying');
  await sleep(DOUBLE_VERIFY_DELAY_MS);
  const second = await runSingleProbe(site);

  if (second.isUp === 1) {
    log.info(
      { firstError: first.errorMessage, secondResponseMs: second.responseTimeMs },
      'check.double_verify.rescued'
    );
    return { ...second, doubleVerifyRescued: true };
  }

  log.info(
    { firstError: first.errorMessage, secondError: second.errorMessage },
    'check.double_verify.confirmed_down'
  );
  // Keep the original failure result so the recorded error message
  // describes the first (presumably actionable) failure, not the retry.
  return { ...first, doubleVerifyConfirmed: true };
}

async function runActiveProbe(site) {
  const log = logger.child({ siteId: site.id, siteName: site.name });
  const checkType = site.check_type || 'status';
  // HEAD probe is only valid when we don't need the response body. Any
  // assertion against the body (string / json) requires GET.
  const bodyRequired = checkType === 'string' || checkType === 'json';
  const useHead = !!site.cloudflare_mode
    && !bodyRequired
    && (site.method || 'GET').toUpperCase() === 'GET';
  const baseMethod = useHead ? 'HEAD' : (site.method || 'GET').toUpperCase();
  const timeoutMs = Math.max(1000, site.timeout_ms || 10000);
  const headers = buildHeaders(site);
  const dispatcher = dispatcherFor(site);
  // Follow redirects toggle stores 0/1; we map to 0 or 5 hops.
  const maxRedirections = site.follow_redirects ? 5 : 0;
  const bodyInfo = pickRequestBody(site);
  if (bodyInfo.body != null && bodyInfo.contentType && !headers['Content-Type'] && !headers['content-type']) {
    headers['Content-Type'] = bodyInfo.contentType;
  }

  log.trace({ url: site.url, method: baseMethod, timeoutMs, hasBody: !!bodyInfo.body, skipTls: !!site.skip_tls_verify, follow: !!site.follow_redirects }, 'check.start');

  let res;
  try {
    const policy = netguard.policyFor(site);
    res = await fetchWithTiming({ method: baseMethod, url: site.url, headers, timeoutMs, body: bodyInfo.body, maxRedirections, dispatcher, policy });
    if (baseMethod === 'HEAD' && res.status === 405) {
      log.trace('check.head_not_allowed_falling_back_to_get');
      res = await fetchWithTiming({ method: 'GET', url: site.url, headers, timeoutMs, maxRedirections, dispatcher, policy });
    }
  } catch (err) {
    const name = err?.name || err?.code || 'Error';
    const msg = err?.message || String(err);
    const errorMessage = name === 'AbortError' || msg === 'timeout' ? `timeout after ${timeoutMs}ms` : `${name}: ${msg}`;
    log.debug({ err: errorMessage }, 'check.network_failed');
    return {
      isUp: 0,
      statusCode: null,
      responseTimeMs: null,
      errorMessage,
      challenged: false,
    };
  }

  const challenge = cf.detectChallenge({ status: res.status, headers: res.headers, body: res.body });
  if (challenge.challenged) {
    log.warn({ status: res.status, reason: challenge.reason }, 'check.cloudflare_challenge');
    return {
      isUp: null,
      statusCode: res.status,
      responseTimeMs: res.responseTimeMs,
      errorMessage: `cloudflare:${challenge.reason}`,
      challenged: true,
    };
  }

  let pass = false;
  let why = '';

  if (checkType === 'status') {
    const expected = parseExpectedStatus(site.expected_status);
    pass = expected.includes(res.status);
    if (!pass) why = `status ${res.status} not in [${expected.join(',')}]`;
  } else if (checkType === 'string') {
    if (res.status >= 400) {
      pass = false;
      why = `http ${res.status} (string check)`;
    } else {
      pass = res.body.includes(site.expected_string || '');
      if (!pass) why = `body did not contain expected string`;
    }
  } else if (checkType === 'regex') {
    if (res.status >= 400) {
      pass = false;
      why = `http ${res.status} (regex check)`;
    } else {
      const raw = String(site.expected_string || '').trim();
      try {
        // Accept either /pattern/flags or a bare pattern (default flags=i).
        const m = raw.match(/^\/(.+)\/([gimsuy]*)$/);
        const re = m ? new RegExp(m[1], m[2]) : new RegExp(raw, 'i');
        pass = regexTestWithTimeout(re, res.body, REGEX_TIMEOUT_MS);
        if (!pass) why = `body did not match regex /${m ? m[1] : raw}/${m ? m[2] : 'i'}`;
      } catch (e) {
        pass = false;
        why = `invalid regex: ${e.message}`;
      }
    }
  } else if (checkType === 'json') {
    if (res.status >= 400) {
      pass = false;
      why = `http ${res.status} (json check)`;
    } else {
      try {
        const parsed = JSON.parse(res.body);
        const got = getJsonPath(parsed, site.json_path);
        const exp = site.expected_json_value;
        pass = String(got) === String(exp);
        // The fetched value is deliberately not echoed: it would turn the
        // check into a read channel for whatever the probe can reach.
        if (!pass) why = got === undefined
          ? `json path "${site.json_path}" not found`
          : `json path "${site.json_path}" did not match the expected value`;
      } catch (e) {
        pass = false;
        why = `invalid json body: ${e.message}`;
      }
    }
  }

  // Response-time threshold — applied after the primary assertion passes so
  // the reason gets surfaced consistently even if the underlying check was OK.
  if (pass && site.max_response_time_ms && Number.isFinite(site.max_response_time_ms)) {
    if (res.responseTimeMs > site.max_response_time_ms) {
      pass = false;
      why = `response too slow: ${res.responseTimeMs}ms > ${site.max_response_time_ms}ms`;
    }
  }

  log.trace(
    { status: res.status, responseTimeMs: res.responseTimeMs, pass, why: pass ? undefined : why },
    'check.evaluated'
  );

  // Best-effort: capture cert info for HTTPS probes so the dashboard can
  // surface expiry data even for plain status / string / json monitors.
  // We don't fail the check on TLS issues here — that's what the dedicated
  // cert monitor type is for.
  let certInfo = null;
  if (pass && /^https:\/\//i.test(site.url || '')) {
    certInfo = await captureCertSideChannel(site);
  }

  return {
    isUp: pass ? 1 : 0,
    statusCode: res.status,
    responseTimeMs: res.responseTimeMs,
    errorMessage: pass ? null : why,
    challenged: false,
    cert: certInfo,
  };
}

async function evaluateHeartbeat(site) {
  const db = require('../db');
  const rows = await db.query(
    `SELECT ${db.diffSecondsSql('last_heartbeat_at', db.nowMs())} AS age_seconds
       FROM sites WHERE id = ?`,
    [site.id]
  );
  const ageSec = rows[0]?.age_seconds;
  if (ageSec == null) {
    // Never pinged yet — stay inconclusive rather than DOWN, so a freshly
    // created monitor doesn't page anyone before the cron job is even wired up.
    return {
      isUp: null,
      statusCode: null,
      responseTimeMs: null,
      errorMessage: 'waiting for first heartbeat',
      challenged: false,
    };
  }

  let tolerated;
  if (site.heartbeat_schedule_kind === 'cron' && site.heartbeat_cron) {
    // For cron schedules we accept any ping up to (next expected ping +
    // grace). The "next expected" is the next occurrence of the cron
    // counted from the last ping, so a late ping is still tolerated until
    // the next slot lapses.
    try {
      const cronParser = require('cron-parser');
      const tz = site.heartbeat_timezone || 'UTC';
      const ref = new Date(Date.now() - ageSec * 1000);
      const it = cronParser.CronExpressionParser.parse(site.heartbeat_cron, { currentDate: ref, tz });
      const nextDue = it.next().toDate();
      const slack = Math.max(0, site.heartbeat_grace_seconds || 60);
      const cutoff = nextDue.getTime() + slack * 1000;
      tolerated = Math.max(60, Math.floor((cutoff - (Date.now() - ageSec * 1000)) / 1000));
      if (Date.now() > cutoff) {
        return {
          isUp: 0,
          statusCode: null,
          responseTimeMs: null,
          errorMessage: `no heartbeat for ${ageSec}s (cron "${site.heartbeat_cron}" missed, due by ${nextDue.toISOString()} + ${slack}s)`,
          challenged: false,
        };
      }
    } catch (err) {
      tolerated = (site.interval_seconds || 60) + (site.heartbeat_grace_seconds || 60);
    }
  } else {
    tolerated = (site.interval_seconds || 60) + (site.heartbeat_grace_seconds || 60);
  }

  if (ageSec > tolerated) {
    return {
      isUp: 0,
      statusCode: null,
      responseTimeMs: null,
      errorMessage: `no heartbeat for ${ageSec}s (tolerated ${tolerated}s)`,
      challenged: false,
    };
  }
  // If the last terminal ping was an explicit failure, keep the monitor down
  // until a new success arrives — regardless of recency.
  if (site.last_heartbeat_kind === 'failure') {
    return {
      isUp: 0,
      statusCode: null,
      responseTimeMs: null,
      errorMessage: `last heartbeat reported failure${site.last_heartbeat_exit_code != null ? ` (exit ${site.last_heartbeat_exit_code})` : ''}`,
      challenged: false,
    };
  }
  return {
    isUp: 1,
    statusCode: null,
    responseTimeMs: null,
    errorMessage: null,
    challenged: false,
  };
}

module.exports = {
  runCheck,
  runCertCheck,
  runDomainCheck,
  runTcpCheck,
  runPingCheck,
  runDnsCheck,
  evaluateHeartbeat,
  sharedAgent,
  captureCertSideChannel,
};
