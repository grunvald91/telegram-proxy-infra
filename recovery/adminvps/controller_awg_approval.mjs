/** Trusted-controller-only runtime approval after independently reviewed,
 * node-attested material and successful enrollment. No DB mutations or keys
 * sent to GitHub; approval does not authorize customer publication. */
import {createHash,createPublicKey,createPrivateKey,sign,verify} from 'node:crypto';
import {constants,lstatSync,openSync,closeSync,writeFileSync,fsyncSync} from 'node:fs';
import {dirname,resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {targetTrust,protectedRead} from './controller_enrollment.mjs';

const SHA=/^[a-f0-9]{64}$/;
const SIG=/^[A-Za-z0-9_-]{86}$/;
const NODE=/^rebuild-(fi|de)-[a-z0-9]{4,16}$/;
const BINARIES=['amneziawg-go','awg','awg-quick'];
const MATERIAL=['schemaVersion','nodeId','endpointHost','nodePublicSha256','controllerPublicSha256',
 'configSha256','serverPublicKeySha256','sourceBinarySha256','awgPool','egressInterface'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===fields.slice().sort().join(',');
const digest=x=>createHash('sha256').update(x).digest('hex');
const fail=()=>{throw Error('Replacement AWG approval rejected');};
const checkPool=x=>typeof x==='string'&&/^10\.73\.(0|[1-9][0-9]{0,2})\.0\/24$/.test(x)&&Number(x.split('.')[2])<=255&&Number(x.split('.')[2])!==91;
const hashes=x=>exact(x,BINARIES)&&BINARIES.every(k=>typeof x[k]==='string'&&SHA.test(x[k]));
function sigbytes(x){
  if(typeof x!=='string'||!SIG.test(x))fail();
  const raw=Buffer.from(x,'base64url');
  if(raw.length!==64||raw.toString('base64url')!==x)fail();
  return raw;
}
export function runtimeMessage(m){
  if(!exact(m,MATERIAL)||m.schemaVersion!==1||!NODE.test(m.nodeId)||m.endpointHost!==m.nodeId+'.mnebyvpn.site'||
    ![m.nodePublicSha256,m.controllerPublicSha256,m.configSha256,m.serverPublicKeySha256].every(v=>typeof v==='string'&&SHA.test(v))||
    m.nodePublicSha256===m.controllerPublicSha256||!hashes(m.sourceBinarySha256)||!checkPool(m.awgPool)||
    typeof m.egressInterface!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(m.egressInterface)||['lo','awg0'].includes(m.egressInterface))fail();
  return Buffer.from(JSON.stringify(['MNEBYVPN_REPLACEMENT_AWG_RUNTIME_V1',1,m.nodeId,m.endpointHost,
    m.nodePublicSha256,m.controllerPublicSha256,m.configSha256,m.serverPublicKeySha256,
    BINARIES.map(k=>m.sourceBinarySha256[k]),m.awgPool,m.egressInterface,1]),'ascii');
}
export function attestationMessage(material){
  return Buffer.from(JSON.stringify(['MNEBYVPN_REPLACEMENT_AWG_MATERIAL_V1',digest(runtimeMessage(material))]),'ascii');
}
export function checkedMaterial(cfg,pkg,nodePublic){
  const binding=targetTrust(cfg.target,cfg.trust);
  if(!exact(pkg,['material','materialSha256','nodeSignature'])||!Buffer.isBuffer(nodePublic)||nodePublic.length!==44||
    digest(nodePublic)!==binding.identityHash||!hashes(cfg.reviewedBinaryHashes)||typeof cfg.reviewedMaterialSha256!=='string'||
    !SHA.test(cfg.reviewedMaterialSha256))fail();
  const m=pkg.material,message=runtimeMessage(m),sha=digest(message);
  if(sha!==pkg.materialSha256||sha!==cfg.reviewedMaterialSha256||m.nodeId!==binding.nodeId||m.endpointHost!==binding.host||
     m.nodePublicSha256!==binding.identityHash||m.controllerPublicSha256!==cfg.trust.controller_public_sha256||
     m.awgPool!==cfg.target.awg_pool||BINARIES.some(k=>m.sourceBinarySha256[k]!==cfg.reviewedBinaryHashes[k]))fail();
  const publicKey=createPublicKey({key:nodePublic,format:'der',type:'spki'});
  if(publicKey.asymmetricKeyType!=='ed25519'||!verify(null,attestationMessage(m),publicKey,sigbytes(pkg.nodeSignature)))fail();
  return {binding,material:m,publicSpki:nodePublic.toString('base64url'),message};
}
export async function issue(cfg,pkg,nodePublic,signingKey,db){
  const {binding,material,publicSpki,message}=checkedMaterial(cfg,pkg,nodePublic);
  if(signingKey.type!=='private'||signingKey.asymmetricKeyType!=='ed25519'||
    !createPublicKey(signingKey).export({format:'der',type:'spki'}).equals(binding.controllerPublic))fail();
  const client=await db.connect();
  try{
    await client.query('BEGIN READ ONLY');
    const answer=await client.query('SELECT endpoint_host,identity_public_spki,status,enrolled_at FROM vpn_node_enrollment_inventory WHERE node_id=$1',[binding.nodeId]);
    const row=answer.rows[0];
    if(answer.rows.length!==1||!row||row.status!=='enrolled'||row.endpoint_host!==binding.host||
       row.identity_public_spki!==publicSpki||!(row.enrolled_at instanceof Date)||!Number.isFinite(row.enrolled_at.getTime()))fail();
    const signature=sign(null,message,signingKey).toString('base64url');
    if(!verify(null,message,createPublicKey(signingKey),sigbytes(signature)))fail();
    await client.query('COMMIT');
    return {...material,approvalRevision:1,signature};
  }catch(e){await client.query('ROLLBACK');throw e;}
  finally{client.release();}
}
function trustedParent(path){
  if(typeof path!=='string'||!path.startsWith('/')||resolve(path)!==path||/[\r\n\u0000]/.test(path)||path.length>1024)fail();
  for(let d=dirname(path);;d=dirname(d)){
    const m=lstatSync(d);
    if(!m.isDirectory()||m.isSymbolicLink()||m.uid!==0||(m.mode&0o022)!==0)fail();
    if(d==='/')break;
  }
}
function output(path,approval){
  trustedParent(path);
  const fd=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{writeFileSync(fd,JSON.stringify(approval)+'\n');fsyncSync(fd);}
  finally{closeSync(fd);}
}
async function main(){
  if(process.argv.length!==3||typeof process.getuid!=='function'||process.getuid()!==0||
     process.env.MNEBYVPN_ENV!=='production'||process.env.MNEBYVPN_REPLACEMENT_AWG_APPROVAL!=='enabled'||
     !/^postgres(?:ql)?:\/\//.test(process.env.DATABASE_URL||''))fail();
  const cfg=JSON.parse(protectedRead(process.argv[2],16384));
  if(!exact(cfg,['target','trust','nodeSpkiFile','materialFile','reviewedMaterialSha256','reviewedBinaryHashes','controllerSigningKeyFile','outputFile','applicationRelease','applicationCommit']))fail();
  const ref='8547c6eacd5d161e0830f9346da0c2af7f889311';
  if(cfg.applicationCommit!==ref||cfg.applicationRelease!=='/opt/mnebyvpn-controller/releases/'+ref)fail();
  const pgfile=join(cfg.applicationRelease,'node_modules/pg/lib/index.js');
  trustedParent(pgfile);
  const ms=lstatSync(pgfile);
  if(!ms.isFile()||ms.isSymbolicLink()||ms.uid!==0||(ms.mode&0o022)!==0)fail();
  const {default:pg}=await import(pathToFileURL(pgfile).href);
  const node=protectedRead(cfg.nodeSpkiFile,100),pkg=JSON.parse(protectedRead(cfg.materialFile,4096));
  const raw=protectedRead(cfg.controllerSigningKeyFile,8192);
  let key;
  try{key=createPrivateKey(raw);}catch{key=createPrivateKey({key:raw,format:'der',type:'pkcs8'});}
  const db=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1});
  try{
    const approval=await issue(cfg,pkg,node,key,db);
    output(cfg.outputFile,approval);
    console.log('REPLACEMENT_AWG_APPROVAL_ISSUED=true;CUSTOMER_PUBLICATION=false');
  }finally{await db.end();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  main().catch(()=>{console.error('REPLACEMENT_AWG_APPROVAL_BLOCKED=true');process.exitCode=2;});
}
