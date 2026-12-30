# Salesforce JWT Bearer demo

The user signs in with Salesforce first (OAuth authorization code flow + PKCE, identity only). Each update then signs a JWT with `sub` set to the Salesforce username stored in their server-side session (never taken from the browser), so the Account edit is recorded under that user (not an integration user).

## Run

```bash
npm install
cp .env.example .env      # then paste your consumer key
# put your private key next to server.js as server.key
npm start
```

Open http://localhost:3000

## Files

- `server.js` - Express backend (`GET /auth/login`, `GET /callback`, `POST /logout`, `GET /me`, `POST /update`)
- `public/index.html` - the UI
- `server.key` - your RSA private key (the matching certificate is uploaded to the Salesforce app). Never commit this.
- `.env` - `SF_CONSUMER_KEY`, `SF_CONSUMER_SECRET`, `SF_LOGIN_URL`, `SF_REDIRECT_URI`, `SESSION_SECRET`

## Salesforce app requirements

- JWT Bearer flow enabled on the external client app, with the certificate (`server.crt`) uploaded
- OAuth scopes: `api`, plus `openid` and `profile` (Sign in with Salesforce)
- Authorization Code flow enabled, with callback URL `http://localhost:3000/callback`
- The user must be pre-authorized for the app (permission set or profile assigned to the app), otherwise the token call fails

## Common token errors

| Error | Usual cause |
| --- | --- |
| `invalid_grant: user hasn't approved this consumer` | User not pre-authorized for the app |
| `invalid_grant: no such user` | Wrong `sub` username, or wrong login URL (sandbox users need `https://test.salesforce.com`) |
| `invalid_grant: audience is invalid` | `aud` does not match the login URL |
| `invalid_client_id` | Wrong consumer key |
| `invalid_grant: invalid assertion` | Private key does not match the uploaded certificate |
