import {LoginFlow} from '../dist/index.js';
export function fixture() {
  const pending = new Map();
  let exchanges = 0;
  const result = {tokens:{access_token:'server-only-token'},identity:{issuer:'https://passport.example',subject:'pairwise-user'}};
  const session = {state:'random-state-with-enough-entropy',nonce:'nonce',verifier:'pkce-verifier',createdAt:Date.now()};
  const flow = new LoginFlow({redirectUri:'https://shop.example/auth/mypassport/callback', client:{
    begin:async () => ({url:new URL('https://passport.example/mobile/authorize?state='+session.state),session}),
    complete:async () => {exchanges++;return result;}
  },store:{put:async (state,value,ttl) => {if(ttl!==600)throw new Error('TTL');pending.set(state,value);},take:async state => {const value=pending.get(state);pending.delete(state);return value;}}});
  return {flow,result,session,pending,exchanges:()=>exchanges};
}
