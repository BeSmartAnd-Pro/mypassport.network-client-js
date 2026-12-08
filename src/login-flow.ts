import {timingSafeEqual} from 'node:crypto';
import type {AuthorizationSession, MyPassportClient} from './index.js';

/** Implement take as an atomic read-and-delete (e.g. Redis GETDEL). */
export interface AuthorizationStore {
  put(state: string, session: AuthorizationSession, ttlSeconds: number): Promise<void>;
  take(state: string): Promise<AuthorizationSession | undefined>;
}
export type LoginResult = Awaited<ReturnType<MyPassportClient['complete']>>;
export interface LoginFlowOptions {
  client: Pick<MyPassportClient, 'begin' | 'complete'>;
  redirectUri: string;
  store: AuthorizationStore;
  scopes?: string[];
  language?: string;
}
export class LoginFlow {
  readonly redirectUri: URL;
  constructor(private readonly options: LoginFlowOptions) {
    this.redirectUri = new URL(options.redirectUri);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(this.redirectUri.hostname);
    if (this.redirectUri.protocol !== 'https:' && !(local && this.redirectUri.protocol === 'http:')) throw new Error('Use an HTTPS callback');
    if (this.redirectUri.username || this.redirectUri.password || this.redirectUri.hash || this.redirectUri.search) throw new Error('Callback must not contain credentials, a query or a fragment');
  }
  async begin() {
    const {url, session} = await this.options.client.begin(this.redirectUri.href, this.options.scopes, this.options.language);
    await this.options.store.put(session.state, session, 600);
    return {url, browserState: session.state};
  }
  async complete(callback: URL, browserState: string | undefined): Promise<LoginResult> {
    const states = callback.searchParams.getAll('state');
    const state = states[0];
    if (!state || states.length !== 1 || !browserState || state.length > 256 || browserState.length > 256) throw new Error('Invalid login state');
    const left = Buffer.from(state), right = Buffer.from(browserState);
    if (left.length !== right.length || !timingSafeEqual(left, right)) throw new Error('Invalid login state');
    if (callback.origin !== this.redirectUri.origin || callback.pathname !== this.redirectUri.pathname) throw new Error('Invalid callback URL');
    const session = await this.options.store.take(state);
    if (!session || session.state !== state) throw new Error('Login session already consumed or expired');
    if (callback.searchParams.has('error')) throw new Error('Authorization declined');
    return this.options.client.complete(callback, session);
  }
}
export function successUrl(flow: LoginFlow, path: string): URL {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new Error('Use a local success path');
  const url = new URL(path, flow.redirectUri.origin);
  if (url.origin !== flow.redirectUri.origin) throw new Error('Use a local success path');
  return url;
}
