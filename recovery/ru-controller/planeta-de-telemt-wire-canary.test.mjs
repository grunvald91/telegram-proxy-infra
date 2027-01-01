import test from 'node:test';
import assert from 'node:assert/strict';
import {exercisePlanetaDeTelemt,reviewTarget} from './planeta-de-telemt-wire-canary.mjs';
function fixture({wrongAccept=false,wireFails=false,revokeFails=false,wrongExpiry=false,collision=false,ambiguous=false}={}){
 let user=null,issued='',writes=0,disables=0,probes=0;
 const admin={
   async get(){return collision?{username:'existing'}:user;},
   async ensure(name,secret,expiry){
     writes++;issued=secret;
     user={username:name,enabled:true,in_runtime:true,
       expiration_rfc3339:new Date(expiry.getTime()+(wrongExpiry?1000:0)).toISOString()};
     if(ambiguous)throw Error('MUTATION_TIMEOUT');
     return true;
   },
   async disable(){disables++;if(revokeFails)return false;user={...user,enabled:false};return true;}
 };
 const probe=async (v)=>{
   probes++;
   assert.equal(v.host,'127.0.0.1');assert.equal(v.port,19446);
   assert.equal(v.tlsDomain,'xapi.ozon.ru');assert.equal(v.dc,2);
   assert.equal(v.connectTimeoutMs,2000);assert.equal(v.responseTimeoutMs,4000);
   const ok=wrongAccept||(!wireFails&&user?.enabled===true&&v.secret===issued);
   return {ok,mode:'faketls',dc:2,resPqNonceVerified:ok};
 };
 return {admin,probe,counts:()=>({writes,disables,probes})};
}
test('exact fixed route; create, actual proof contract, revoke, fresh negative',async()=>{
 const f=fixture();const r=await exercisePlanetaDeTelemt(reviewTarget,f.admin,f.probe);
 assert.deepEqual(r,{syntheticCreate:true,exactExpiry:true,wireResPq:true,
   wrongSecretNoResPq:true,revokedApi:true,revokedFreshHandshakeNoResPq:true,subscriberPublication:false});
 assert.deepEqual(f.counts(),{writes:1,disables:1,probes:3});
});
test('reject other hosts, publication, ports and overridden target fields before any call',async()=>{
 for(const patch of [{exitIp:'217.11.167.91'},{localPort:443},{localHost:'0.0.0.0'},
   {subscriberPublicationAllowed:true},{extra:true},{nodeId:'rebuild-de-planeta2027'}]){
   const f=fixture();await assert.rejects(exercisePlanetaDeTelemt({...reviewTarget,...patch},f.admin,f.probe),/EXACT_PLANETA_REVIEW_REQUIRED/);
   assert.deepEqual(f.counts(),{writes:0,disables:0,probes:0});
 }
});
test('collision and wrong secret accepted block writes',async()=>{
 for(const opt of [{collision:true},{wrongAccept:true}]){
   const f=fixture(opt);await assert.rejects(exercisePlanetaDeTelemt(reviewTarget,f.admin,f.probe));
   assert.equal(f.counts().writes,0);assert.equal(f.counts().disables,0);
 }
});
test('failed proof, wrong expiry or ambiguous mutation revoke exactly once',async()=>{
 for(const opt of [{wireFails:true},{wrongExpiry:true},{ambiguous:true}]){
   const f=fixture(opt);await assert.rejects(exercisePlanetaDeTelemt(reviewTarget,f.admin,f.probe));
   assert.equal(f.counts().writes,1);assert.equal(f.counts().disables,1);
 }
});
test('revoke failure blocks result',async()=>{
 const f=fixture({revokeFails:true});await assert.rejects(exercisePlanetaDeTelemt(reviewTarget,f.admin,f.probe),/REVOKE_UNCONFIRMED/);
 assert.equal(f.counts().disables,1);
});
test('TCP reachability or inconsistent nonce proof is never accepted',async()=>{
 const f=fixture();const fake=async()=>({ok:true,mode:'faketls',dc:2,resPqNonceVerified:false});
 await assert.rejects(exercisePlanetaDeTelemt(reviewTarget,f.admin,fake),/WIRE_RESULT_INCONSISTENT/);
 assert.equal(f.counts().writes,0);
});
