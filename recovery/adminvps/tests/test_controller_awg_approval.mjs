import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {dirname,resolve} from 'node:path';
import {runtimeMessage,attestationMessage,checkedMaterial,issue} from '../controller_awg_approval.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'../../..');
const sha=x=>createHash('sha256').update(x).digest('hex');
const spki=k=>k.export({type:'spki',format:'der'});
function fixture(region='fi'){
  const node=generateKeyPairSync('ed25519'),controller=generateKeyPairSync('ed25519'),ssh=generateKeyPairSync('ed25519');
  const nodePublic=spki(node.publicKey),controllerPublic=spki(controller.publicKey);
  const sshblob=Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),spki(ssh.publicKey).subarray(12)]);
  const node_id='rebuild-'+region+'-test01',stage_hostname=node_id+'.mnebyvpn.site';
  const target={schema_version:1,country:region,node_id,ssh_ipv4:'8.8.4.4',stage_hostname,host_key_fingerprint:'SHA256:'+'a'.repeat(43),
                awg_pool:region==='fi'?'10.73.93.0/24':'10.73.94.0/24',approved_for_staging:true,subscriber_publication_allowed:false};
  const trust={schema_version:1,node_id,stage_hostname,node_public_sha256:sha(nodePublic),controller_public_spki:controllerPublic.toString('base64'),
               controller_public_sha256:sha(controllerPublic),enrollment_ssh_public:'ssh-ed25519 '+sshblob.toString('base64'),enrollment_ssh_sha256:sha(sshblob),
               approved_for_enrollment_stage:true,subscriber_publication_allowed:false};
  const material={schemaVersion:1,nodeId:node_id,endpointHost:stage_hostname,nodePublicSha256:sha(nodePublic),controllerPublicSha256:sha(controllerPublic),
                  configSha256:'a'.repeat(64),serverPublicKeySha256:'b'.repeat(64),sourceBinarySha256:{'awg':'c'.repeat(64),'amneziawg-go':'d'.repeat(64),'awg-quick':'e'.repeat(64)},
                  awgPool:target.awg_pool,egressInterface:'ens3'};
  const packageFor=(m)=>({material:m,materialSha256:sha(runtimeMessage(m)),nodeSignature:sign(null,attestationMessage(m),node.privateKey).toString('base64url')});
  const pkg=packageFor(material);
  const cfg={target,trust,reviewedMaterialSha256:pkg.materialSha256,reviewedBinaryHashes:material.sourceBinarySha256};
  const row={endpoint_host:stage_hostname,identity_public_spki:nodePublic.toString('base64url'),status:'enrolled',enrolled_at:new Date()};
  return {cfg,pkg,nodePublic,controllerPublic,controller,node,row,packageFor};
}
function db(row){
  const calls=[];
  return {calls,connect:async()=>({query:async(q,args)=>{calls.push([q,args]);return {rows:q.startsWith('SELECT')?[row]:[]};},release:()=>{calls.push(['release']);}})};
}
test('both regions: real node attestation, enrolled read-only DB and Python approval ABI',async()=>{
  for(const region of ['fi','de']){
    const f=fixture(region),database=db(f.row);
    const approval=await issue(f.cfg,f.pkg,f.nodePublic,f.controller.privateKey,database);
    assert.equal(approval.approvalRevision,1);
    assert.deepEqual(database.calls.map(x=>x[0]),['BEGIN READ ONLY','SELECT endpoint_host,identity_public_spki,status,enrolled_at FROM vpn_node_enrollment_inventory WHERE node_id=$1','COMMIT','release']);
    assert.deepEqual(database.calls[1][1],[f.cfg.target.node_id]);
    const result=spawnSync('python3',['-B','-c',`
import base64,json,sys
sys.path[:0]=['nodekit','recovery/adminvps']
import replacement_awg_policy as p
x=json.load(sys.stdin)
p.verify(x['approval'],base64.b64decode(x['node']),base64.b64decode(x['controller']))
assert p.material_digest(x['material'])==x['digest']
print('verified')
`],{cwd:root,input:JSON.stringify({approval,node:f.nodePublic.toString('base64'),controller:f.controllerPublic.toString('base64'),material:f.pkg.material,digest:f.pkg.materialSha256}),encoding:'utf8'});
    assert.equal(result.status,0,result.stderr);
    assert.equal(result.stdout.trim(),'verified');
  }
});
test('reject wrong node or controller, altered material, independent build pin, unsigned review and unenrolled DB',async()=>{
  const f=fixture();
  for(const overrides of [
    {cfg:{...f.cfg,reviewedMaterialSha256:'a'.repeat(64)}},
    {cfg:{...f.cfg,reviewedBinaryHashes:{...f.cfg.reviewedBinaryHashes,awg:'f'.repeat(64)}}},
    {pkg:{...f.pkg,nodeSignature:'A'.repeat(86)}},
    {pkg:{...f.pkg,material:{...f.pkg.material,egressInterface:'eth0'}}},
    {pkg:f.packageFor({...f.pkg.material,awgPool:'10.73.94.0/24'})},
    {nodePublic:fixture('de').nodePublic},
  ])assert.throws(()=>checkedMaterial(overrides.cfg??f.cfg,overrides.pkg??f.pkg,overrides.nodePublic??f.nodePublic));
  for(const row of [{...f.row,status:'approved'},{...f.row,endpoint_host:'fi.mnebyvpn.site'},{...f.row,enrolled_at:null}]){
    const database=db(row);
    await assert.rejects(issue(f.cfg,f.pkg,f.nodePublic,f.controller.privateKey,database));
    assert.equal(database.calls[2][0],'ROLLBACK');
  }
  const database=db(f.row);
  await assert.rejects(issue(f.cfg,f.pkg,f.nodePublic,f.node.privateKey,database));
  assert.deepEqual(database.calls,[]);
});
