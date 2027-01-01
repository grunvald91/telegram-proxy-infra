/** Trusted controller-local replacement enrollment. Reuses MNEBYVPN's generic
 * transactional begin/completeNodeEnrollment; no other DB writes or publisher.
 * Private keys and database credentials remain on the trusted controller. */
import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {constants,lstatSync,fstatSync,openSync,closeSync,readSync,readFileSync} from 'node:fs';
import {dirname,resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {isIPv4,BlockList} from 'node:net';

const NODE=/^rebuild-(fi|de)-[a-z0-9]{4,16}$/;
const SHA=/^[a-f0-9]{64}$/;
const FP=/^SHA256:[A-Za-z0-9+/]{43}$/;
const MAX=2048;
export const PINNED_APP_SOURCES=Object.freeze({
  'packages/provisioning/src/node-enrollment.ts':'3e28c0a497edef78b396ca608ea8ca56e645d185f13233582535dff524177cc0',
  'apps/service/src/awg-controller-delivery-worker.ts':'9d5e7643617e85c70073b8c19ff96b0a4b766809a135339e97a1f162b3632f37',
});
const banned=new BlockList();
for(const [ip,bits] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]]) banned.addSubnet(ip,bits,'ipv4');
for(const address of ['89.125.90.101','188.120.254.223','217.11.167.91']) banned.addAddress(address,'ipv4');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const die=()=>{throw Error('Replacement enrollment contract rejected');};
const exact=(obj,fields)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).sort().join(',')===fields.slice().sort().join(',');
const stageFields=['schema_version','country','node_id','ssh_ipv4','stage_hostname','host_key_fingerprint','awg_pool','approved_for_staging','subscriber_publication_allowed'];
const trustFields=['schema_version','node_id','stage_hostname','node_public_sha256','controller_public_spki','controller_public_sha256','enrollment_ssh_public','enrollment_ssh_sha256','approved_for_enrollment_stage','subscriber_publication_allowed'];
const b64canonical=(value)=>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(value))die();const raw=Buffer.from(value,'base64');if(raw.toString('base64')!==value)die();return raw;};

export function targetTrust(t,u){
  if(!exact(t,stageFields)||!exact(u,trustFields)||t.schema_version!==1||u.schema_version!==1||
     !NODE.test(t.node_id)||t.country!==t.node_id.split('-')[1]||t.stage_hostname!==t.node_id+'.mnebyvpn.site'||
     !isIPv4(t.ssh_ipv4)||banned.check(t.ssh_ipv4,'ipv4')||!FP.test(t.host_key_fingerprint)||
     typeof t.awg_pool!=='string'||!/^10\.73\.(?:0|[1-9][0-9]{0,2})\.0\/24$/.test(t.awg_pool)||Number(t.awg_pool.split('.')[2])>255||Number(t.awg_pool.split('.')[2])===91||
     t.approved_for_staging!==true||t.subscriber_publication_allowed!==false||u.node_id!==t.node_id||u.stage_hostname!==t.stage_hostname||
     u.approved_for_enrollment_stage!==true||u.subscriber_publication_allowed!==false||
     ![u.node_public_sha256,u.controller_public_sha256,u.enrollment_ssh_sha256].every(x=>typeof x==='string'&&SHA.test(x))||
     u.node_public_sha256===u.controller_public_sha256)die();
  const publicKey=b64canonical(u.controller_public_spki);
  try{if(publicKey.length!==44||digest(publicKey)!==u.controller_public_sha256||createPublicKey({key:publicKey,format:'der',type:'spki'}).asymmetricKeyType!=='ed25519')die();}catch{die();}
  if(typeof u.enrollment_ssh_public!=='string'||!/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/.test(u.enrollment_ssh_public))die();
  const blob=b64canonical(u.enrollment_ssh_public.split(' ')[1]);
  const header=Buffer.from('0000000b7373682d6564323535313900000020','hex');
  if(blob.length!==51||!blob.subarray(0,19).equals(header)||digest(blob)!==u.enrollment_ssh_sha256||blob.subarray(19).equals(publicKey.subarray(12)))die();
  return {nodeId:t.node_id,host:t.stage_hostname,ip:t.ssh_ipv4,controllerPublic:publicKey,identityHash:u.node_public_sha256,sshKeyHash:u.enrollment_ssh_sha256,hostFingerprint:t.host_key_fingerprint};
}

export function rootPath(path){
  if(typeof path!=='string'||!path.startsWith('/')||resolve(path)!==path||path.includes('\u0000')||/[\r\n]/.test(path)||path.length>1024)die();
  for(let parent=dirname(path);;parent=dirname(parent)){
    const st=lstatSync(parent);if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o022)!==0)die();
    if(parent==='/')break;
  }
  const s=lstatSync(path);if(!s.isFile()||s.isSymbolicLink()||s.uid!==0||(s.mode&0o077)!==0)die();
  return path;
}
export function protectedRead(path,maximum){
  rootPath(path);
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const st=fstatSync(fd);if(!st.isFile()||st.uid!==0||(st.mode&0o077)!==0||st.nlink!==1||st.size<1||st.size>maximum)die();
    const data=Buffer.alloc(st.size+1);if(readSync(fd,data,0,data.length,0)!==st.size)die();return data.subarray(0,st.size);
  }finally{closeSync(fd);}
}
export function checkedKnownHost(raw,binding){
  // Exact single alias, plaintext ED25519 public key and independent fingerprint.
  if(typeof raw!=='string'||!raw.endsWith('\n')||raw.slice(0,-1).includes('\n'))die();
  const parts=raw.slice(0,-1).split(' ');
  if(parts.length!==3||parts[0]!==binding.host||parts[1]!=='ssh-ed25519')die();
  const blob=b64canonical(parts[2]);
  const prefix=Buffer.from('0000000b7373682d6564323535313900000020','hex');
  if(blob.length!==51||!blob.subarray(0,19).equals(prefix))die();
  if('SHA256:'+createHash('sha256').update(blob).digest('base64').replace(/=+$/,'')!==binding.hostFingerprint)die();
  return true;
}
export function sshArgs(binding,config){
  return ['-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519','-o','UserKnownHostsFile='+config.knownHostsFile,'-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no','-o','HostKeyAlias='+binding.host,'-o','HostName='+binding.ip,'-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ControlMaster=no','-o','ProxyCommand=none','-o','LogLevel=ERROR','-o','ConnectTimeout=8','-i',config.sshIdentityFile,'root@'+binding.host,'false'];
}
export function parseProof(out,challenge,contract){
  if(typeof out!=='string'||Buffer.byteLength(out)>MAX||!out.endsWith('\n')||out.slice(0,-1).includes('\n'))die();
  let proof;try{proof=JSON.parse(out);}catch{die();}
  const fields=['challengeId','nodeId','endpointHost','publicSpki','nonce','signature'];
  if(!exact(proof,fields)||out!==JSON.stringify(proof,Object.keys(proof).sort())+'\n'||
    fields.filter(k=>k!=='signature').some(k=>proof[k]!==challenge[k])||!contract.verifyNodeEnrollmentProof(proof))die();
  return proof;
}
/** No production authorization: the generic DB module demands an independently
 * approved inventory row and consumes one challenge atomically. On failure, never
 * retry with a different identity, mint another challenge or update the row. */
export async function enroll(binding,config,db,signingKey,contract,{runner=spawnSync,read=protectedRead,now=()=>new Date()}={}){
  const node=read(config.nodeSpkiFile,100);
  if(node.length!==44||digest(node)!==binding.identityHash||createPublicKey({key:node,format:'der',type:'spki'}).asymmetricKeyType!=='ed25519')die();
  if(signingKey.type!=='private'||signingKey.asymmetricKeyType!=='ed25519'||!createPublicKey(signingKey).export({format:'der',type:'spki'}).equals(binding.controllerPublic))die();
  checkedKnownHost(read(config.knownHostsFile,4096).toString('ascii'),binding);
  // Check private key ownership without reading its value. Verify that its
  // public half matches the reviewed, node-restricted delivery key.
  if(read===protectedRead)rootPath(config.sshIdentityFile);
  const publicSsh=runner('/usr/bin/ssh-keygen',['-y','-P','','-f',config.sshIdentityFile],{encoding:'utf8',timeout:8000,maxBuffer:MAX});
  if(publicSsh.status!==0||publicSsh.error||!/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\n$/.test(publicSsh.stdout)||digest(b64canonical(publicSsh.stdout.split(' ')[1].trim()))!==binding.sshKeyHash)die();
  const request={nodeId:binding.nodeId,endpointHost:binding.host,publicSpki:node.toString('base64url')};
  const original=await contract.beginNodeEnrollment(db,request,signingKey);
  if(Object.keys(request).some(k=>original[k]!==request[k])||!(original.expiresAt instanceof Date)||
     !verify(null,contract.enrollmentControllerChallengeMessage(original),createPublicKey(signingKey),Buffer.from(original.controllerSignature,'base64url')))die();
  // The DB's one-use expiration is unchanged. Resign a shorter authenticated
  // challenge to accommodate clock skew, without widening the original TTL.
  const expiry=Math.min(original.expiresAt.getTime(),now().getTime()+3*60*1000);
  if(!Number.isFinite(expiry)||expiry<=now().getTime())die();
  const challenge={...original,expiresAt:new Date(expiry)};
  challenge.controllerSignature=sign(null,contract.enrollmentControllerChallengeMessage(challenge),signingKey).toString('base64url');
  const payload=JSON.stringify(challenge)+'\n';if(Buffer.byteLength(payload)>MAX)die();
  const response=runner('/usr/bin/ssh',sshArgs(binding,config),{input:payload,encoding:'utf8',timeout:20000,maxBuffer:MAX});
  if(response.status!==0||response.error)die();
  const proof=parseProof(response.stdout,challenge,contract);
  const accepted=await contract.completeNodeEnrollment(db,proof);
  if(accepted.nodeId!==binding.nodeId||accepted.state!=='testing')die();
  return {nodeId:binding.nodeId,state:'testing',published:false};
}

// Run on the trusted controller only, not Actions. Config supplies root-owned
// files and an independently verified, immutable GitHub-built application path.
async function main(){
  if(process.argv.length!==3||typeof process.getuid!=='function'||process.getuid()!==0||
     process.env.MNEBYVPN_ENV!=='production'||process.env.MNEBYVPN_REPLACEMENT_ENROLLMENT!=='enabled'||
     !/^postgres(?:ql)?:\/\//.test(process.env.DATABASE_URL||''))die();
  const cfg=JSON.parse(protectedRead(process.argv[2],16384));
  if(!exact(cfg,['target','trust','nodeSpkiFile','knownHostsFile','sshIdentityFile','controllerSigningKeyFile','applicationRelease','applicationCommit']))die();
  const sourceCommit='8547c6eacd5d161e0830f9346da0c2af7f889311';
  if(cfg.applicationCommit!==sourceCommit||cfg.applicationRelease!=='/opt/mnebyvpn-controller/releases/'+sourceCommit)die();
  const binding=targetTrust(cfg.target,cfg.trust);
  // Path ownership of these trusted immutable application release modules is
  // checked before import. The full release must be built from the pinned GitHub commit.
  const moduleFile=(p)=>{const f=join(cfg.applicationRelease,p);const s=lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.uid!==0||(s.mode&0o022)!==0)die();for(let d=dirname(f);;d=dirname(d)){const m=lstatSync(d);if(!m.isDirectory()||m.isSymbolicLink()||m.uid!==0||(m.mode&0o022)!==0)die();if(d==='/')break;}if(Object.hasOwn(PINNED_APP_SOURCES,p)&&(s.size>1000000||digest(readFileSync(f))!==PINNED_APP_SOURCES[p]))die();return pathToFileURL(f).href;};
  const contract=await import(moduleFile('packages/provisioning/src/node-enrollment.ts'));
  const {trustedControllerKey}=await import(moduleFile('apps/service/src/awg-controller-delivery-worker.ts'));
  const {default:pg}=await import(moduleFile('node_modules/pg/lib/index.js'));
  const key=trustedControllerKey(cfg.controllerSigningKeyFile,digest(binding.controllerPublic));
  const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1});
  try{const result=await enroll(binding,cfg,pool,key,contract);console.log(JSON.stringify(result));}finally{await pool.end();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  main().catch(()=>{console.error('REPLACEMENT_CONTROLLER_ENROLLMENT_BLOCKED=true');process.exitCode=2;});
}
