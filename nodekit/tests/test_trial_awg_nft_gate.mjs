import test from 'node:test';
import assert from 'node:assert/strict';
import {closedTrialTable,closePeerRules,allowPeerRules,trialAwgGate} from '../trial-awg-nft-gate.mjs';
const binding={interface:'awgtrial0',trial:true,ip:'192.0.2.2',allowedIps:'192.0.2.2/32',peerSha256:'a'.repeat(64)};
test('trial firewall scope and kernel timeout are isolated from existing AWG',()=>{
 const script=closedTrialTable();
 for(const hook of ['input','output','forward'])assert.match(script,new RegExp('hook '+hook));
 assert.match(script,/flags timeout/);
 assert.doesNotMatch(script,/"awg0"/);
 assert.match(script,/meta nfproto != ipv4 drop/);
 assert.match(allowPeerRules(binding.ip,5000),/timeout 5000ms/);
 for(const ip of ['1.2.3.4; flush ruleset','::1','192.0.2.2/24'])assert.throws(()=>closePeerRules(ip));
 assert.throws(()=>allowPeerRules(binding.ip,45001));
});
test('only verified trial /32 binding can create gate; deadline is never reset',async()=>{
 let tick=1000;const scripts=[];
 const gate=trialAwgGate({verifiedBinding:binding,mono:()=>tick,apply:async(s)=>{scripts.push(s);}});
 for(const wrong of [{...binding,interface:'awg0'},{...binding,trial:false},{...binding,allowedIps:'0.0.0.0/0'}])assert.throws(()=>trialAwgGate({verifiedBinding:wrong}));
 await gate.close();await gate.allowUntil(8000);
 assert.match(scripts[1],/timeout 5000ms/);
 tick=6500;
 await assert.rejects(gate.allowUntil(8000));
 assert.equal(scripts.length,2);
});
