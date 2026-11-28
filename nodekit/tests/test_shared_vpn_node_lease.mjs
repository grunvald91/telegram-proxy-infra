import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign,verify} from 'node:crypto';
import {TrialNodeLease} from '../shared-vpn-node-lease.mjs';
const req=['version','nodeId','countryCode','op','entitlementId','connectionId','peerSha256','issuedAt','nonce'];
const dec=['version','nodeId','countryCode','op','entitlementId','connectionId','peerSha256','requestSha256','result','decidedAt','leaseUntil'];
const wire=(tag,keys,x)=>Buffer.from(JSON.stringify([tag,...keys.map(k=>x[k])]));
const hash=x=>createHash('sha256').update(x).digest('hex');
function fixture(){
 const node=generateKeyPairSync('ed25519'),ctrl=generateKeyPairSync('ed25519');
 const der=ctrl.publicKey.export({format:'der',type:'spki'});
 let ms=Date.parse('2026-11-28T20:00:00.000Z'),tick=0;
 let failure='',deadline=0;
 const events=[];
 const gate={hardTimeout:true,close:async()=>{events.push('close');deadline=0;},allowUntil:async(d)=>{events.push('allow');deadline=d;}};
 const exchange=async(r)=>{
   events.push(r.op);
   if(failure==='offline')throw Error('offline');
   const payload=wire('MNEBYVPN_SHARED_VPN_ADMISSION_REQUEST_V1',req,r);
   assert.ok(verify(null,payload,node.publicKey,Buffer.from(r.signature,'base64url')));
   const result=failure==='deny'?'DENY_LIMIT':{claim:'ADMITTED',refresh:'REFRESHED',release:'RELEASED'}[r.op];
   const body={version:1,nodeId:r.nodeId,countryCode:r.countryCode,op:r.op,entitlementId:r.entitlementId,connectionId:r.connectionId,peerSha256:r.peerSha256,requestSha256:hash(payload),result,decidedAt:new Date(ms).toISOString(),leaseUntil:result==='ADMITTED'||result==='REFRESHED'?new Date(ms+10000).toISOString():null};
   if(failure==='binding')body.connectionId=randomUUID();
   return {...body,signature:sign(null,wire('MNEBYVPN_SHARED_VPN_ADMISSION_DECISION_V1',dec,body),ctrl.privateKey).toString('base64url')};
 };
 const opts={nodeId:'fi-test-01',countryCode:'FI',entitlementId:randomUUID(),peerSha256:'a'.repeat(64),nodeKey:node.privateKey,controllerPin:{identityPublicSpki:der.toString('base64url'),identityPublicSha256:hash(der)},exchange,gate,clock:()=>ms,mono:()=>tick};
 return {opts,events,advance:n=>{ms+=n;tick+=n;},fail:x=>{failure=x;},allowed:()=>deadline>tick};
}
test('local gate starts closed and independent deadline survives missing refresh',async()=>{
 const f=fixture(),lease=new TrialNodeLease(f.opts);
 assert.equal(f.allowed(),false);
 assert.equal(await lease.claim(),true);
 assert.deepEqual(f.events,['close','claim','allow']);
 assert.equal(f.allowed(),true);
 f.advance(9001);
 assert.equal(f.allowed(),false);
 assert.equal(await lease.refresh(),false);
 assert.equal(await lease.claim(),false);
});
test('denials, controller outage and wrong session never enable local transport',async()=>{
 for(const mode of ['deny','offline','binding']){
   const f=fixture();f.fail(mode);
   assert.equal(await new TrialNodeLease(f.opts).claim(),false);
   assert.equal(f.allowed(),false);
 }
 const f=fixture(),lease=new TrialNodeLease(f.opts);
 assert.equal(await lease.claim(),true);
 f.fail('offline');assert.equal(await lease.refresh(),false);assert.equal(f.allowed(),false);
});
test('release closes traffic before freeing the shared slot, missing hard gate rejected',async()=>{
 const f=fixture(),lease=new TrialNodeLease(f.opts);
 assert.throws(()=>new TrialNodeLease({...f.opts,gate:{...f.opts.gate,hardTimeout:false}}));
 await lease.claim();await lease.release();
 assert.deepEqual(f.events.slice(-2),['close','release']);
 assert.equal(f.allowed(),false);
});
