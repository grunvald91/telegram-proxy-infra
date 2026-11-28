// Node-side shared admission V1. No network listener or production installer.
import {createHash,createPublicKey,randomBytes,randomUUID,sign,verify} from 'node:crypto';
import {performance} from 'node:perf_hooks';
const reqTag='MNEBYVPN_SHARED_VPN_ADMISSION_REQUEST_V1';
const decTag='MNEBYVPN_SHARED_VPN_ADMISSION_DECISION_V1';
const reqFields=['version','nodeId','countryCode','op','entitlementId','connectionId','peerSha256','issuedAt','nonce'];
const decFields=['version','nodeId','countryCode','op','entitlementId','connectionId','peerSha256','requestSha256','result','decidedAt','leaseUntil'];
const bytes=(tag,fields,value)=>Buffer.from(JSON.stringify([tag,...fields.map(k=>value[k])]));
const hash=b=>createHash('sha256').update(b).digest('hex');
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const hex=/^[a-f0-9]{64}$/;
function instant(s){
 if(typeof s!=='string'||!Number.isFinite(Date.parse(s))||new Date(s).toISOString()!==s)throw Error('Invalid timestamp');
 return Date.parse(s);
}
function pinnedKey(pin){
 const raw=Buffer.from(pin.identityPublicSpki,'base64url');
 if(raw.length!==44||raw.toString('base64url')!==pin.identityPublicSpki||hash(raw)!==pin.identityPublicSha256)throw Error('Controller pin mismatch');
 const key=createPublicKey({key:raw,format:'der',type:'spki'});
 if(key.asymmetricKeyType!=='ed25519')throw Error('Invalid controller identity');
 return key;
}
export function verifyDecision(signed,request,key,now){
 if(!signed||Object.keys(signed).length!==decFields.length+1||!decFields.every(k=>Object.hasOwn(signed,k)))throw Error('Invalid decision fields');
 const sig=Buffer.from(signed.signature??'','base64url');
 if(sig.length!==64||sig.toString('base64url')!==signed.signature||!verify(null,bytes(decTag,decFields,signed),key,sig))throw Error('Invalid controller signature');
 for(const k of ['version','nodeId','countryCode','op','entitlementId','connectionId','peerSha256'])if(signed[k]!==request[k])throw Error('Decision binding mismatch');
 if(signed.requestSha256!==hash(bytes(reqTag,reqFields,request)))throw Error('Wrong request digest');
 const at=instant(signed.decidedAt);
 if(Math.abs(now-at)>15000)throw Error('Stale decision');
 const expected={claim:'ADMITTED',refresh:'REFRESHED',release:'RELEASED'}[request.op];
 if(signed.result!==expected){
   if(signed.leaseUntil!==null||!(/^(DENY_[A-Z_]+|ALREADY_RELEASED)$/.test(signed.result)))throw Error('Invalid denial');
   return null;
 }
 if(request.op==='release'){
   if(signed.leaseUntil!==null)throw Error('Release has lease');
   return null;
 }
 const until=instant(signed.leaseUntil);
 if(until<=now||until<=at||until-at>45000)throw Error('Invalid lease');
 return until;
}

/** One authenticated transport session. Gate MUST be initially closed and
 * enforce a local hard timeout independent of this process. The adapter
 * must bind this handle to the verified transport identity, never client input.
 * No default permissive gate is supplied. Calls are serialized. */
export class TrialNodeLease {
 constructor({nodeId,countryCode,entitlementId,peerSha256,nodeKey,controllerPin,exchange,gate,clock=Date.now,mono=()=>performance.now()}){
   if(!/^[a-z0-9][a-z0-9-]{2,39}$/.test(nodeId)||nodeId.endsWith('-')||!['DE','FI'].includes(countryCode)||!uuid.test(entitlementId)||!hex.test(peerSha256)||/^0+$/.test(peerSha256)||nodeKey?.type!=='private'||nodeKey.asymmetricKeyType!=='ed25519')throw Error('Invalid node session');
   if(typeof exchange!=='function'||typeof gate?.close!=='function'||typeof gate?.allowUntil!=='function'||gate.hardTimeout!==true)throw Error('Independent transport deadline gate required');
   Object.assign(this,{nodeId,countryCode,entitlementId,peerSha256,nodeKey,exchange,gate,clock,mono});
   this.controller=pinnedKey(controllerPin);this.connectionId=randomUUID();this.state='NEW';this.deadline=0;this.queue=Promise.resolve();
 }
 run(fn){const task=this.queue.then(fn);this.queue=task.catch(()=>{});return task;}
 async request(op){
   const start=this.mono();
   const r={version:1,nodeId:this.nodeId,countryCode:this.countryCode,op,entitlementId:this.entitlementId,connectionId:this.connectionId,peerSha256:this.peerSha256,issuedAt:new Date(this.clock()).toISOString(),nonce:randomBytes(32).toString('hex')};
   const response=await this.exchange({...r,signature:sign(null,bytes(reqTag,reqFields,r),this.nodeKey).toString('base64url')});
   const until=verifyDecision(response,r,this.controller,this.clock());
   // Conservative bound from BOTH local wall time and measured round trip.
   if(until===null)return 0;
   return Math.floor(Math.min(until-this.clock(),until-instant(response.decidedAt)-(this.mono()-start))-1000);
 }
 async closeLocal(){
   // On close failure never tell controller that the slot is free.
   this.state='CLOSED';this.deadline=0;await this.gate.close();
 }
 claim(){return this.run(async()=>{
   if(this.state!=='NEW')return false;
   await this.closeLocal();
   try{
     const ttl=await this.request('claim');
     if(ttl<=0)return false;
     const end=this.mono()+ttl;
     await this.gate.allowUntil(end);
     if(this.mono()>=end){await this.closeLocal();return false;}
     this.deadline=end;this.state='ACTIVE';return true;
   }catch{await this.closeLocal();return false;}
 });}
 refresh(){return this.run(async()=>{
   if(this.state!=='ACTIVE'||this.mono()>=this.deadline){await this.closeLocal();return false;}
   try{
     const old=this.deadline,ttl=await this.request('refresh');
     if(ttl<=0||this.mono()>=old){await this.closeLocal();return false;}
     const end=this.mono()+ttl;
     await this.gate.allowUntil(end);
     if(this.mono()>=end){await this.closeLocal();return false;}
     this.deadline=end;return true;
   }catch{await this.closeLocal();return false;}
 });}
 release(){return this.run(async()=>{
   await this.closeLocal();
   try{await this.request('release');}catch{/* authoritative lease expires independently */}
 });}
}
