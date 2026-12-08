import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture} from './flow-fixture.mjs';
import {successUrl} from '../dist/index.js';
test('a callback consumes server-side state once',async()=>{
  const f=fixture(); const start=await f.flow.begin();
  const callback=new URL(f.flow.redirectUri);callback.searchParams.set('state',start.browserState);
  assert.deepEqual(await f.flow.complete(callback,start.browserState),f.result);
  await assert.rejects(f.flow.complete(callback,start.browserState),/consumed/);
  assert.equal(f.exchanges(),1);
});
test('another browser cannot consume the login state',async()=>{
  const f=fixture();const start=await f.flow.begin();const callback=new URL(f.flow.redirectUri);callback.searchParams.set('state',start.browserState);
  await assert.rejects(f.flow.complete(callback,'wrong-state'),/state/);
  assert.equal(f.pending.size,1);assert.equal(f.exchanges(),0);
});
test('denial consumes state without exchanging tokens',async()=>{
  const f=fixture();const start=await f.flow.begin();const callback=new URL(f.flow.redirectUri);callback.searchParams.set('state',start.browserState);callback.searchParams.set('error','access_denied');
  await assert.rejects(f.flow.complete(callback,start.browserState),/declined/);
  assert.equal(f.pending.size,0);assert.equal(f.exchanges(),0);
});
test('wrong callback and duplicate state are rejected before consumption',async()=>{
  const f=fixture();const start=await f.flow.begin();
  await assert.rejects(f.flow.complete(new URL('https://evil.example/callback?state='+start.browserState),start.browserState),/callback/);
  await assert.rejects(f.flow.complete(new URL(f.flow.redirectUri+'?state='+start.browserState+'&state=duplicate'),start.browserState),/state/);
  assert.equal(f.pending.size,1);
});
test('success redirects stay on the application origin',()=>{
  const {flow}=fixture();for(const path of ['//evil.example','https://evil.example','/\\evil.example'])assert.throws(()=>successUrl(flow,path));
  assert.equal(successUrl(flow,'/account').href,'https://shop.example/account');
});
