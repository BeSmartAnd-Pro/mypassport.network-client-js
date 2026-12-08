import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { MyPassportClient, ApprovalRequired } from '../dist/index.js';

const keys = await generateKeyPair('RS256');
const otherKeys = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(keys.publicKey), kid: 'test', alg: 'RS256', use: 'sig' };

async function fixture(t) {
  let nonce, verifier, tokenCalls = 0, approval = false;
  const server = createServer(async (request, response) => {
    response.setHeader('Content-Type', 'application/json');
    const issuer = `http://127.0.0.1:${server.address().port}`;
    if (approval && ['/api/profile', '/api/graphql'].includes(request.url)) {
      response.writeHead(428);
      return response.end(JSON.stringify({error:'interaction_required',approval_url:issuer+'/ultra-security?approval=request-id'}));
    }
    if (request.url === '/.well-known/openid-configuration') return response.end(JSON.stringify({ issuer, authorization_endpoint: issuer + '/oauth/authorize', token_endpoint: issuer + '/oauth/token', userinfo_endpoint: issuer + '/oauth/userinfo', jwks_uri: issuer + '/.well-known/jwks.json', response_types_supported: ['code'], subject_types_supported: ['pairwise'], id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['client_secret_post'] }));
    if (request.url === '/.well-known/jwks.json') return response.end(JSON.stringify({keys: [jwk]}));
    if (request.url === '/oauth/token') {
      tokenCalls++;
      let body = ''; for await (const part of request) body += part;
      const form = new URLSearchParams(body);
      assert.equal(form.get('client_id'), 'client-id');
      assert.equal(form.get('client_secret'), 'secret');
      assert.equal(form.get('code_verifier'), verifier);
      const code = form.get('code');
      const atHash = createHash('sha256').update('access-token').digest().subarray(0, 16).toString('base64url');
      const jwt = await new SignJWT({ nonce: code === 'bad-nonce' ? 'wrong' : nonce, at_hash: atHash })
        .setProtectedHeader({ alg: 'RS256', kid: 'test' }).setIssuer(issuer).setAudience('client-id').setSubject('pairwise-subject').setIssuedAt().setExpirationTime('10m')
        .sign(code === 'bad-signature' ? otherKeys.privateKey : keys.privateKey);
      return response.end(JSON.stringify({ access_token: 'access-token', token_type: 'Bearer', expires_in: 600, id_token: jwt }));
    }
    if (request.url === '/api/graphql') {
      assert.equal(request.method, 'POST');
      assert.equal(request.headers.authorization, 'Bearer access-token');
      let body = ''; for await (const part of request) body += part;
      assert.deepEqual(JSON.parse(body), {query:'query { me { sub } }',variables:{id:'address'}});
      return response.end(JSON.stringify({data:{me:{sub:'subject'}}}));
    }
    if (request.url === '/api/profile') {
      assert.equal(request.headers.authorization, 'Bearer access-token');
      return response.end(JSON.stringify({sub: 'pairwise-subject', version: 1, given_name: 'Anna'}));
    }
    response.writeHead(404).end('{}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const issuer = new URL(`http://127.0.0.1:${server.address().port}`);
  const passport = await MyPassportClient.discover(issuer, 'client-id', 'secret');
  const {url, session} = await passport.begin('https://shop.example/callback', ['given_name'], 'de');
  nonce = session.nonce; verifier = session.verifier;
  return {passport, url, session, issuer, requireApproval: () => {approval = true;}, calls: () => tokenCalls, callback: code => new URL(`https://shop.example/callback?state=${session.state}&code=${code}`)};
}

test('PKCE, signed ID token and selected profile work together', async t => {
  const f = await fixture(t);
  assert.equal(f.url.searchParams.get('ui_locales'), 'de');
  assert.equal(f.url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(f.url.searchParams.get('code_challenge'), createHash('sha256').update(f.session.verifier).digest('base64url'));
  const result = await f.passport.complete(f.callback('ok'), f.session);
  assert.equal(result.identity.subject, 'pairwise-subject');
  assert.equal(result.identity.issuer, f.issuer.origin);
  assert.equal((await f.passport.profile(result.tokens.access_token)).given_name, 'Anna');
});

test('wrong state fails before code exchange', async t => {
  const f = await fixture(t); const callback = f.callback('ok'); callback.searchParams.set('state', 'wrong');
  await assert.rejects(f.passport.complete(callback, f.session));
  assert.equal(f.calls(), 0);
});

for (const code of ['bad-nonce', 'bad-signature']) test(`rejects ${code}`, async t => {
  const f = await fixture(t);
  await assert.rejects(f.passport.complete(f.callback(code), f.session));
});

test('GraphQL sends a bearer token and variables to the application API', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.passport.graphql('access-token','query { me { sub } }',{id:'address'}),{data:{me:{sub:'subject'}}});
});

test('Ultra Security exposes a same-issuer approval URL for profile and GraphQL', async t => {
  const f = await fixture(t);
  f.requireApproval();
  for (const retrieve of [() => f.passport.profile('access-token'), () => f.passport.graphql('access-token', '{ me { sub } }')]) {
    await assert.rejects(retrieve, error => error instanceof ApprovalRequired && error.getApprovalUrl().href === f.issuer.origin + '/ultra-security?approval=request-id');
  }
});
