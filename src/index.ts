import * as oidc from 'openid-client';

export type AuthorizationSession = { state: string; nonce: string; verifier: string; createdAt: number };
export type Profile = { sub: string; version: number; given_name?: string; family_name?: string; email?: string; email_verified?: boolean; phone_number?: string; addresses?: Address[] };
export type Address = { id: string; version: number; label: string; kind: string; labels: string[]; recipient: string; company: string; street: string; postalCode: string; city: string; country: string };

export class ApprovalRequired extends Error {
  constructor(private readonly approvalUrl: URL) {
    super('Ultra Security requires approval for this data retrieval.');
    this.name = 'ApprovalRequired';
  }
  getApprovalUrl(): URL { return new URL(this.approvalUrl); }
}

/** Server-only: create one client per application; store session and tokens on the server. */
export class MyPassportClient {
  private constructor(private readonly config: oidc.Configuration, private readonly issuer: URL) {}

  static async discover(issuer: URL, clientId: string, clientSecret: string) {
    const local = issuer.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(issuer.hostname);
    if (issuer.protocol !== 'https:' && !local) throw new Error('Use HTTPS outside localhost');
    const config = await oidc.discovery(issuer, clientId, clientSecret, oidc.ClientSecretPost(clientSecret), local ? { execute: [oidc.allowInsecureRequests] } : undefined);
    oidc.enableNonRepudiationChecks(config);
    return new MyPassportClient(config, issuer);
  }

  async begin(redirectUri: string, scopes: string[] = ['openid'], language?: string) {
    const session: AuthorizationSession = { state: oidc.randomState(), nonce: oidc.randomNonce(), verifier: oidc.randomPKCECodeVerifier(), createdAt: Date.now() };
    const url = oidc.buildAuthorizationUrl(this.config, {
      ...(language ? {ui_locales: language} : {}),
      redirect_uri: redirectUri, scope: [...new Set(['openid', ...scopes])].join(' '),
      state: session.state, nonce: session.nonce, code_challenge: await oidc.calculatePKCECodeChallenge(session.verifier), code_challenge_method: 'S256',
    });
    return { url, session };
  }

  async complete(callbackUrl: URL, session: AuthorizationSession) {
    if (!session || session.createdAt < Date.now() - 600_000 || session.createdAt > Date.now() + 30_000) throw new Error('Expired login session');
    const tokens = await oidc.authorizationCodeGrant(this.config, callbackUrl, {
      pkceCodeVerifier: session.verifier, expectedState: session.state, expectedNonce: session.nonce, idTokenExpected: true,
    });
    const claims = tokens.claims();
    if (!claims) throw new Error('Missing verified ID token');
    return { tokens, identity: { issuer: claims.iss, subject: claims.sub } };
  }

  async refresh(refreshToken: string) {
    return oidc.refreshTokenGrant(this.config, refreshToken);
  }

  async profile(accessToken: string): Promise<Profile> {
    return this.request('GET', '/api/profile', accessToken);
  }

  async graphql<T>(accessToken: string, query: string, variables: Record<string, unknown> = {}): Promise<{ data?: T; errors?: {message:string}[] }> {
    return this.request('POST', '/api/graphql', accessToken, {query, variables});
  }

  async widget(accessToken: string, addressId: string): Promise<{ url: string; expires_in: number }> {
    return this.request('POST', '/api/widget-sessions', accessToken, { address_id: addressId });
  }

  private async request<T>(method: string, path: string, accessToken: string, body?: object): Promise<T> {
    const response = await fetch(new URL(path, this.issuer), { method, redirect: 'error', headers: { Authorization: `Bearer ${accessToken}`, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined, cache: 'no-store' });
    if (response.status === 428) {
      const error = await response.json() as {error?: string; approval_url?: string};
      if (error.error === 'interaction_required' && typeof error.approval_url === 'string') {
        const url = new URL(error.approval_url);
        if (url.origin === this.issuer.origin && url.pathname === '/ultra-security') throw new ApprovalRequired(url);
      }
    }
    if (!response.ok) throw new Error(`mypassport API: HTTP ${response.status}`);
    return response.json() as Promise<T>;
  }
}

export {LoginFlow, successUrl, type AuthorizationStore, type LoginFlowOptions, type LoginResult} from './login-flow.js';
