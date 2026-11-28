// Candidate for a dedicated trial-only AWG interface. Never run against awg0.
// The installer must establish this table BEFORE making trial peers reachable.
// No automatic installation, no edits to existing paid firewall or interfaces.
import {isIPv4} from 'node:net';
import {execFile} from 'node:child_process';
import {performance} from 'node:perf_hooks';
export const trialInterface='awgtrial0';
const table='mnebyvpn_trial_awg';
const set='admitted_v4';

export function closedTrialTable(){
 return `table inet ${table} {
  set ${set} { type ipv4_addr; flags timeout; timeout 45s; }
  chain input_guard {
   type filter hook input priority -150; policy accept;
   iifname "${trialInterface}" ip saddr @${set} return
   iifname "${trialInterface}" drop
  }
  chain output_guard {
   type filter hook output priority -150; policy accept;
   oifname "${trialInterface}" ip daddr @${set} return
   oifname "${trialInterface}" drop
  }
  chain forward_guard {
   type filter hook forward priority -150; policy accept;
   iifname "${trialInterface}" ip saddr != @${set} drop
   oifname "${trialInterface}" ip daddr != @${set} drop
   iifname "${trialInterface}" meta nfproto != ipv4 drop
   oifname "${trialInterface}" meta nfproto != ipv4 drop
  }
 }`;
}
// nft 'destroy element' is idempotent on absent elements; require a version
// supporting it and verify via the disposable namespace CI before deployment.
export function closePeerRules(ip){
 if(!isIPv4(ip))throw Error('Expected canonical IPv4 peer address');
 return `destroy element inet ${table} ${set} { ${ip} }\n`;
}
export function allowPeerRules(ip,ttlMs){
 if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>45000)throw Error('Unsafe lease timeout');
 return closePeerRules(ip)+`add element inet ${table} ${set} { ${ip} timeout ${ttlMs}ms }\n`;
}
async function nftBatch(script){
 // Bounded helper, no shell interpolation. Commands are generated above.
 // The kernel timeout remains authoritative if this process exits.
 await new Promise((resolve,reject)=>{
   const p=execFile('/usr/sbin/nft',['-f','-'],{timeout:1000,maxBuffer:16384},err=>err?reject(Error('Trial nft transaction failed')):resolve());
   p.stdin.on('error',()=>{});p.stdin.end(script);
 });
}
/** Create only AFTER trusted AWG enrollment and live /32 AllowedIPs check.
 * verifiedBinding is supplied by a trusted local adapter, not customer input.
 * The entire dedicated interface is closed by default; no paid address shares it.
 */
export function trialAwgGate({verifiedBinding,apply=nftBatch,mono=()=>performance.now()}){
 if(!verifiedBinding||verifiedBinding.interface!==trialInterface||
    verifiedBinding.trial!==true||!isIPv4(verifiedBinding.ip)||
    verifiedBinding.allowedIps!==verifiedBinding.ip+'/32'||
    typeof verifiedBinding.peerSha256!=='string'||!/^[a-f0-9]{64}$/.test(verifiedBinding.peerSha256))
   throw Error('Verified dedicated trial peer binding required');
 const ip=verifiedBinding.ip;
 return {
   hardTimeout:true,
   async close(){await apply(closePeerRules(ip));},
   async allowUntil(deadline){
     // Reserve 2 seconds for dispatch and the bounded nft helper. Do not
     // extend an absolute monotonic lease by execution time.
     const ttl=Math.floor(deadline-mono()-2000);
     if(!Number.isFinite(deadline)||ttl<=0||ttl>45000)throw Error('Lease too short or invalid');
     await apply(allowPeerRules(ip,ttl));
     if(mono()>=deadline){await apply(closePeerRules(ip));throw Error('Lease expired during install');}
   },
 };
}
