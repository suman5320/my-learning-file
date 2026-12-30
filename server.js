require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const jwt = require('jsonwebtoken');

const API_VERSION = 'v68.0';
const PORT = 3000;

const CONSUMER_KEY = process.env.SF_CONSUMER_KEY;
const CONSUMER_SECRET = process.env.SF_CONSUMER_SECRET || ''; // needed if the app requires a secret for the web server flow
const LOGIN_URL = (process.env.SF_LOGIN_URL || 'https://login.salesforce.com').replace(/\/+$/, '');
const REDIRECT_URI = process.env.SF_REDIRECT_URI || `http://localhost:${PORT}/callback`;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

if (!CONSUMER_KEY) {
  console.error('Missing SF_CONSUMER_KEY in .env');
  process.exit(1);
}

let PRIVATE_KEY;
try {
  PRIVATE_KEY = fs.readFileSync(path.join(__dirname, 'server.key'), 'utf8');
} catch (e) {
  console.error('Could not read server.key next to server.js:', e.message);
  process.exit(1);
}

const app = express();
app.use(express.json());
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', maxAge: 60 * 60 * 1000 },
  })
);
app.use(express.static(path.join(__dirname, 'public')));

class StepError extends Error {
  constructor(step, message, status = 500) {
    super(message);
    this.step = step;
    this.status = status;
  }
}

function sfErrorText(body) {
  if (!body) return 'No response body';
  if (Array.isArray(body)) {
    return body.map((e) => `${e.errorCode || 'ERROR'}: ${e.message}`).join(' | ');
  }
  if (body.error) {
    return `${body.error}${body.error_description ? ': ' + body.error_description : ''}`;
  }
  if (typeof body === 'string') return body;
  return JSON.stringify(body);
}

async function readBody(res) {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

const b64url = (buf) => buf.toString('base64url');

// ---------------------------------------------------------------------------
// Sign in with Salesforce (OAuth 2.0 authorization code flow + PKCE).
// This only proves WHO the user is. Data access still uses the JWT bearer flow.
// ---------------------------------------------------------------------------

// Step 1: send the browser to Salesforce to log in
app.get('/auth/login', (req, res) => {
  const state = b64url(crypto.randomBytes(16));
  const codeVerifier = b64url(crypto.randomBytes(32));
  const codeChallenge = b64url(crypto.createHash('sha256').update(codeVerifier).digest());

  req.session.oauth = { state, codeVerifier };

  const url = new URL(`${LOGIN_URL}/services/oauth2/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: CONSUMER_KEY,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    prompt: 'login', // always show the Salesforce login screen, so you can demo different users
  }).toString();

  req.session.save(() => res.redirect(url.toString()));
});

function backToUi(res, message) {
  res.redirect('/?autherror=' + encodeURIComponent(message));
}

// Step 2: Salesforce sends the browser back here with a code
app.get('/callback', async (req, res) => {
  const { code, state, error, error_description } = req.query;
  const saved = req.session.oauth;
  delete req.session.oauth;

  if (error) {
    return backToUi(res, `${error}${error_description ? ': ' + error_description : ''}`);
  }
  if (!saved || !state || state !== saved.state) {
    return backToUi(res, 'Login state mismatch. Please try signing in again.');
  }
  if (!code) {
    return backToUi(res, 'No authorization code returned by Salesforce.');
  }

  try {
    // Exchange the code for tokens
    const params = {
      grant_type: 'authorization_code',
      code,
      client_id: CONSUMER_KEY,
      redirect_uri: REDIRECT_URI,
      code_verifier: saved.codeVerifier,
    };
    if (CONSUMER_SECRET) params.client_secret = CONSUMER_SECRET;

    const tokenRes = await fetch(`${LOGIN_URL}/services/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(params),
    });
    const tokenBody = await readBody(tokenRes);
    if (!tokenRes.ok) {
      return backToUi(res, `Token exchange failed (${tokenRes.status}) - ${sfErrorText(tokenBody)}`);
    }

    // Ask Salesforce who just logged in
    const infoRes = await fetch(`${tokenBody.instance_url}/services/oauth2/userinfo`, {
      headers: { Authorization: `Bearer ${tokenBody.access_token}` },
    });
    const info = await readBody(infoRes);
    if (!infoRes.ok || !info || !info.preferred_username) {
      return backToUi(
        res,
        `Could not read the user's identity (${infoRes.status}) - ${sfErrorText(info)}. Check the openid and profile scopes on the app.`
      );
    }

    // The user's own access token is not kept or used. We only needed their identity.
    req.session.regenerate((err) => {
      if (err) return backToUi(res, 'Could not start session');
      req.session.login = info.name || info.preferred_username;
      req.session.sfUsername = info.preferred_username;
      req.session.save(() => res.redirect('/'));
    });
  } catch (e) {
    console.error('[callback]', e);
    backToUi(res, `Sign-in failed: ${e.message}`);
  }
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

app.get('/me', (req, res) => {
  if (!req.session.sfUsername) return res.status(401).json({ loggedIn: false });
  res.json({ loggedIn: true, login: req.session.login, sfUsername: req.session.sfUsername });
});

// ---------------------------------------------------------------------------
// JWT bearer flow: the server acts as the signed-in user
// ---------------------------------------------------------------------------

async function getAccessToken(username) {
  const assertion = jwt.sign(
    {
      iss: CONSUMER_KEY,
      sub: username, // the signed-in user's Salesforce username
      aud: LOGIN_URL,
      exp: Math.floor(Date.now() / 1000) + 180, // 3 minutes
    },
    PRIVATE_KEY,
    { algorithm: 'RS256' }
  );

  const res = await fetch(`${LOGIN_URL}/services/oauth2/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }),
  });
  const body = await readBody(res);
  if (!res.ok) {
    throw new StepError('token', `Token request failed (${res.status}) - ${sfErrorText(body)}`, 401);
  }
  return { accessToken: body.access_token, instanceUrl: body.instance_url };
}

async function patchAccount({ accessToken, instanceUrl }, accountId, description) {
  const res = await fetch(
    `${instanceUrl}/services/data/${API_VERSION}/sobjects/Account/${accountId}`,
    {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ Description: description }),
    }
  );
  if (!res.ok) {
    const body = await readBody(res);
    throw new StepError('update', `Account update failed (${res.status}) - ${sfErrorText(body)}`, res.status);
  }
}

async function getLastModifiedBy({ accessToken, instanceUrl }, accountId) {
  const soql = `SELECT LastModifiedBy.Name FROM Account WHERE Id = '${accountId}'`;
  const res = await fetch(
    `${instanceUrl}/services/data/${API_VERSION}/query?q=${encodeURIComponent(soql)}`,
    { headers: { Authorization: `Bearer ${accessToken}` } }
  );
  const body = await readBody(res);
  if (!res.ok) {
    throw new StepError('query', `Query failed (${res.status}) - ${sfErrorText(body)}`, res.status);
  }
  if (!body.records || body.records.length === 0) {
    throw new StepError('query', 'Account not found after update (or not visible to this user)', 404);
  }
  return body.records[0].LastModifiedBy.Name;
}

app.post('/update', async (req, res) => {
  if (!req.session.sfUsername) {
    return res.status(401).json({ success: false, step: 'auth', error: 'Not signed in' });
  }
  // Username comes from the server-side session only; anything the browser sends is ignored
  const username = req.session.sfUsername;
  const { accountId, description } = req.body || {};

  if (!accountId || typeof description !== 'string') {
    return res.status(400).json({ success: false, error: 'accountId and description are required' });
  }
  if (!/^[a-zA-Z0-9]{15,18}$/.test(accountId)) {
    return res.status(400).json({ success: false, error: 'accountId must be a 15 or 18 character Salesforce Id' });
  }

  try {
    const sfSession = await getAccessToken(username);
    await patchAccount(sfSession, accountId, description);
    const lastModifiedBy = await getLastModifiedBy(sfSession, accountId);
    res.json({ success: true, accountId, actedAs: username, lastModifiedBy });
  } catch (err) {
    console.error(`[${err.step || 'unexpected'}]`, err.message);
    res.status(err.status && err.status >= 400 ? err.status : 500).json({
      success: false,
      step: err.step || 'unexpected',
      error: err.message,
    });
  }
});

app.listen(PORT, () => {
  console.log(`Demo running at http://localhost:${PORT}`);
  console.log(`Login URL: ${LOGIN_URL}`);
  console.log(`Callback URL (add this to the Salesforce app): ${REDIRECT_URI}`);
});
