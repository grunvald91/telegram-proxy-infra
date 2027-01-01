/** Trusted controller-only synthetic grant/revoke over independently pinned SSH.
 * No production entitlement allocation, billing mutation, or publication. */
import {createHash,createPrivateKey,createPublicKey,randomBytes,sign,verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {targetTrust,checkedKnownHost,sshArgs,protectedRead,rootPath} from './controller_enrollment.mjs';
const SHA=/^[a-f0-9]{64}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const SIGNATURE=/^[A-Za-z0-9_-]{86}$/;
const PREFLIGHT='MNEBYVPN_REPLACEMENT_AWG_DELIVERY_PREFLIGHT_V1\n';
const FIELDS=['schema_version','node_id','stage_hostname','delivery_ssh_public','delivery_ssh_sha256',
 'synthetic_entitlement_id','synthetic_peer_sha256','approved_for_synthetic_delivery','subscriber_publication_allowed'];
const sha=x=>createHash('sha256').update(x).digest('hex');
const fail=()=>{throw Error('Replacement synthetic AWG delivery refused');};
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===f.slice().sort().join(',');
const b64=x=>{if(typeof x!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(x))fail();const b=Buffer.from(x,'base64');if(b.toString('base64')!==x)fail();return b;};
function sig(x){if(typeof x!=='string'||!SIGNATURE.test(x))fail();const b=Buffer.from(x,'base64url');if(b.length!==64||b.toString('base64url')!==x)fail();return b;}
export function deliveryBinding(cfg,nodePublic){
  const bind=targetTrust(cfg.target,cfg.trust),d=cfg.delivery;
  if(!exact(d,FIELDS)||d.schema_version!==1||d.node_id!==bind.nodeId||d.stage_hostname!==bind.host||
      d.approved_for_synthetic_delivery!==true||d.subscriber_publication_allowed!==false||!UUID.test(d.synthetic_entitlement_id)||
      !SHA.test(d.synthetic_peer_sha256)||!SHA.test(d.delivery_ssh_sha256)||!Buffer.isBuffer(nodePublic)||
      nodePublic.length!==44||sha(nodePublic)!==bind.identityHash)fail();
  const key=createPublicKey({key:nodePublic,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||typeof d.delivery_ssh_public!=='string'||!/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/.test(d.delivery_ssh_public))fail();
  const blob=b64(d.delivery_ssh_public.split(' ')[1]);
  const prefix=Buffer.from('0000000b7373682d6564323535313900000020','hex');
  if(blob.length!==51||!blob.subarray(0,19).equals(prefix)||sha(blob)!==d.delivery_ssh_sha256||
     sha(blob)===cfg.trust.enrollment_ssh_sha256||blob.subarray(19).equals(bind.controllerPublic.subarray(12))||
     blob.subarray(19).equals(nodePublic.subarray(12)))fail();
  const client=b64(cfg.clientPublicKey);
  if(client.length!==32||!client.some(x=>x!==0)||sha(client)!==d.synthetic_peer_sha256)fail();
  return {bind,key,address:cfg.target.awg_pool.replace(/0\/24$/,'253'),deliveryHash:d.delivery_ssh_sha256};
}
export function commandPayload(c){return Buffer.from(JSON.stringify(['MNEBYVPN_AWG_LEASE_V1',c.nodeId,c.op,c.entitlementId,c.revision,c.peerPublicKey,c.clientIpv4,c.expiresAt,c.issuedAt,c.nonce]),'utf8');}
export function receiptPayload(r){return Buffer.from(JSON.stringify(['MNEBYVPN_AWG_APPLIED_V1',r.nodeId,r.op,r.entitlementId,r.revision,r.commandSha256,r.appliedAt,r.nonce]),'utf8');}
function response(out){
  if(typeof out!=='string'||Buffer.byteLength(out)>16384||!out.endsWith('\n')||out.slice(0,-1).includes('\n'))fail();
  return JSON.parse(out);
}
export function verifyReceipt(raw,cmd,nodeKey,now){
  const r=response(raw),ack=r.node_receipt;
  if(r.applied!==true||r.published!==false||r.node_id!==cmd.nodeId||
     !exact(ack,['nodeId','op','entitlementId','revision','commandSha256','appliedAt','nonce','signature'])||
     ['nodeId','op','entitlementId','revision'].some(k=>ack[k]!==cmd[k])||
     ack.commandSha256!==sha(commandPayload(cmd))||!SHA.test(ack.nonce)||
     typeof ack.appliedAt!=='string'||!Number.isFinite(Date.parse(ack.appliedAt))||
     new Date(ack.appliedAt).toISOString()!==ack.appliedAt||
     Math.abs(now.getTime()-Date.parse(ack.appliedAt))>180000||
     !verify(null,receiptPayload(ack),nodeKey,sig(ack.signature)))fail();
  return ack;
}
export async function deliver(cfg,nodePublic,signingKey,db,mode,revision,{read=protectedRead,runner=spawnSync,now=()=>new Date()}={}){
  const {bind,key,address,deliveryHash}=deliveryBinding(cfg,nodePublic);
  if(!['grant','revoke'].includes(mode)||!Number.isSafeInteger(revision)||revision<1||revision>1000000000||
     signingKey.type!=='private'||signingKey.asymmetricKeyType!=='ed25519'||
     !createPublicKey(signingKey).export({format:'der',type:'spki'}).equals(bind.controllerPublic))fail();
  checkedKnownHost(read(cfg.knownHostsFile,4096).toString('ascii'),bind);
  // The public half is checked by ssh-keygen; do not read private SSH bytes.
  if(read===protectedRead)rootPath(cfg.sshIdentityFile);
  const pub=runner('/usr/bin/ssh-keygen',['-y','-P','','-f',cfg.sshIdentityFile],{encoding:'utf8',timeout:8000,maxBuffer:2048});
  if(pub.status!==0||pub.error||!/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\n$/.test(pub.stdout)||sha(b64(pub.stdout.split(' ')[1].trim()))!==deliveryHash)fail();
  const client=await db.connect();
  try{
    await client.query('BEGIN READ ONLY');
    const found=await client.query('SELECT 1 FROM entitlements WHERE id=$1::uuid',[cfg.delivery.synthetic_entitlement_id]);
    if(found.rows.length!==0)fail();
    const enrolled=await client.query('SELECT endpoint_host,identity_public_spki,status FROM vpn_node_enrollment_inventory WHERE node_id=$1',[bind.nodeId]);
    const row=enrolled.rows[0];
    if(enrolled.rows.length!==1||row.status!=='enrolled'||row.endpoint_host!==bind.host||row.identity_public_spki!==nodePublic.toString('base64url'))fail();
    await client.query('COMMIT');
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  const send=input=>{
    const res=runner('/usr/bin/ssh',sshArgs(bind,cfg),{input,encoding:'utf8',timeout:35000,maxBuffer:16384});
    if(res.error||res.status!==0)fail();
    return res.stdout;
  };
  const pre=response(send(PREFLIGHT));
  if(pre.node_id!==bind.nodeId||pre.active!==true||pre.synthetic_channel!==true||pre.published!==false)fail();
  const current=now();
  const c={nodeId:bind.nodeId,op:mode,entitlementId:cfg.delivery.synthetic_entitlement_id,revision,
    peerPublicKey:cfg.clientPublicKey,clientIpv4:address,expiresAt:mode==='grant'?new Date(current.getTime()+120000).toISOString():null,
    issuedAt:current.toISOString(),nonce:randomBytes(32).toString('hex')};
  c.signature=sign(null,commandPayload(c),signingKey).toString('base64url');
  verifyReceipt(send(JSON.stringify(c)+'\n'),c,key,now());
  return {nodeId:bind.nodeId,synthetic:true,op:mode,verifiedReceipt:true,published:false};
}
async function main(){
  if(process.argv.length!==5||process.getuid?.()!==0||process.env.MNEBYVPN_ENV!=='production'||process.env.MNEBYVPN_REPLACEMENT_AWG_CANARY!=='enabled'||
     !/^postgres(?:ql)?:\/\//.test(process.env.DATABASE_URL||'')||!/^[1-9]\d{0,9}$/.test(process.argv[4]))fail();
  const cfg=JSON.parse(protectedRead(process.argv[2],16384)),ref='8547c6eacd5d161e0830f9346da0c2af7f889311';
  if(!exact(cfg,['target','trust','delivery','nodeSpkiFile','knownHostsFile','sshIdentityFile','controllerSigningKeyFile','clientPublicKey','applicationRelease','applicationCommit'])||
     cfg.applicationCommit!==ref||cfg.applicationRelease!=='/opt/mnebyvpn-controller/releases/'+ref)fail();
  const pgfile=join(cfg.applicationRelease,'node_modules/pg/lib/index.js');
  for(let d=dirname(pgfile);;d=dirname(d)){
    const s=lstatSync(d);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==0||(s.mode&0o022)!==0)fail();
    if(d==='/')break;
  }
  const st=lstatSync(pgfile);if(!st.isFile()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o022)!==0)fail();
  const {default:pg}=await import(pathToFileURL(pgfile).href);
  const raw=protectedRead(cfg.controllerSigningKeyFile,8192);
  let key;try{key=createPrivateKey(raw);}catch{key=createPrivateKey({key:raw,format:'der',type:'pkcs8'});}finally{raw.fill(0);}
  const db=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1});
  try{console.log(JSON.stringify(await deliver(cfg,protectedRead(cfg.nodeSpkiFile,100),key,db,process.argv[3],Number(process.argv[4]))));}
  finally{await db.end();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  main().catch(()=>{console.error('REPLACEMENT_AWG_SYNTHETIC_DELIVERY_BLOCKED=true');process.exitCode=2;});
}
