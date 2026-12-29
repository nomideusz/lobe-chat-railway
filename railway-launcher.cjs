// Railway launcher for lobehub/lobehub. Runs as root, ends as uid 1001 (nextjs).
const fs = require('node:fs');
const net = require('node:net');
const crypto = require('node:crypto');

const DATA_DIR = process.env.JWKS_DIR || '/data';
const NEXTJS = 1001;

const waitForDb = async () => {
  const u = new URL(process.env.DATABASE_URL);
  const port = Number(u.port || 5432);
  for (let i = 0; i < 120; i++) {
    const ok = await new Promise((r) => {
      const s = net.connect({ host: u.hostname, port }, () => { s.destroy(); r(true); });
      s.on('error', () => r(false));
      s.setTimeout(3000, () => { s.destroy(); r(false); });
    });
    if (ok) return console.log(`✅ Postgres reachable at ${u.hostname}:${port}`);
    if (i === 0) console.log(`⏳ Waiting for Postgres at ${u.hostname}:${port} ...`);
    await new Promise((r) => setTimeout(r, 2500));
  }
  console.error('❌ Postgres never became reachable'); process.exit(1);
};

// JWKS_KEY is required by LobeHub and must be stable across redeploys (OIDC
// tokens are signed with it). Generate once, keep it on the volume.
const ensureJwks = () => {
  if (process.env.JWKS_KEY) return;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const file = `${DATA_DIR}/jwks.json`;
  if (!fs.existsSync(file)) {
    const jwk = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
    Object.assign(jwk, { use: 'sig', kid: crypto.randomBytes(8).toString('hex'), alg: 'RS256' });
    fs.writeFileSync(file, JSON.stringify({ keys: [jwk] }), { mode: 0o600 });
    console.log(`✅ Generated JWKS_KEY -> ${file}`);
  }
  process.env.JWKS_KEY = fs.readFileSync(file, 'utf8');
};

// Railway buckets are private and have no CORS by default; LobeHub uploads from
// the browser with presigned URLs, so the bucket must allow APP_URL. Idempotent.
// Signed by hand (AWS SigV4): since 2.3.12 the image bundles its dependencies and
// has no @aws-sdk/client-s3 in node_modules to load.
const ensureCors = async () => {
  const { S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY, S3_REGION, APP_URL } = process.env;
  if (!S3_ENDPOINT || !S3_BUCKET || !S3_ACCESS_KEY_ID || !S3_SECRET_ACCESS_KEY || !APP_URL) return;
  try {
    const xml = (v) => `<AllowedOrigin>${v}</AllowedOrigin>`;
    const body = '<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><CORSRule>' +
      [new URL(APP_URL).origin, 'http://localhost:3015'].map(xml).join('') +
      ['GET', 'PUT', 'POST', 'HEAD', 'DELETE'].map((m) => `<AllowedMethod>${m}</AllowedMethod>`).join('') +
      '<AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>3000</MaxAgeSeconds>' +
      '</CORSRule></CORSConfiguration>';
    const url = new URL(S3_ENDPOINT);
    const base = url.pathname.replace(/\/+$/, '');
    if (process.env.S3_ENABLE_PATH_STYLE === '1' || net.isIP(url.hostname)) url.pathname = `${base}/${S3_BUCKET}`;
    else { url.hostname = `${S3_BUCKET}.${url.hostname}`; url.pathname = `${base}/`; }
    url.search = '?cors=';
    const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');
    const hmac = (k, v) => crypto.createHmac('sha256', k).update(v).digest();
    const date = new Date().toISOString().replace(/[-:]|\.\d+/g, '');
    const headers = {
      'content-md5': crypto.createHash('md5').update(body).digest('base64'),
      'host': url.host, 'x-amz-content-sha256': sha(body), 'x-amz-date': date,
    };
    const signed = Object.keys(headers).join(';');
    const scope = `${date.slice(0, 8)}/${S3_REGION || 'auto'}/s3/aws4_request`;
    const canonical = ['PUT', url.pathname, 'cors=', ...Object.entries(headers).map(([k, v]) => `${k}:${v}`), '', signed, sha(body)].join('\n');
    const key = scope.split('/').reduce(hmac, `AWS4${S3_SECRET_ACCESS_KEY}`);
    const signature = hmac(key, ['AWS4-HMAC-SHA256', date, scope, sha(canonical)].join('\n')).toString('hex');
    delete headers.host; // fetch sets it
    const res = await fetch(url, {
      method: 'PUT', body, signal: AbortSignal.timeout(20_000),
      headers: { ...headers, authorization: `AWS4-HMAC-SHA256 Credential=${S3_ACCESS_KEY_ID}/${scope}, SignedHeaders=${signed}, Signature=${signature}` },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} ${(await res.text()).match(/<Code>([^<]*)/)?.[1] || ''}`.trim());
    console.log(`✅ Bucket CORS set for ${new URL(APP_URL).origin}`);
  } catch (e) { console.error('⚠️ Could not set bucket CORS (uploads from the browser may fail):', e.message); }
};

(async () => {
  await waitForDb();
  ensureJwks();
  await ensureCors();
  try { fs.chownSync(DATA_DIR, NEXTJS, NEXTJS); for (const f of fs.readdirSync(DATA_DIR)) fs.chownSync(`${DATA_DIR}/${f}`, NEXTJS, NEXTJS); } catch {}
  process.setgid(NEXTJS); process.setuid(NEXTJS);
  process.env.HOME = '/home/nextjs';
  require('/app/startServer.js');
})();
