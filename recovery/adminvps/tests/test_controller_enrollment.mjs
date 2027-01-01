import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,verify,createPublicKey} from 'node:crypto';
import {resolve} from 'node:path';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {targetTrust,checkedKnownHost,sshArgs,enroll,PINNED_APP_SOURCES} from '../controller_enrollment.mjs';

const file=resolve(process.env.MNEBYVPN_NODE_ENROLLMENT_SOURCE||'app-source/packages/provisioning/src/node-enrollment.ts');
const app=await import(pathToFileURL(file).href);
assert.equal(createHash('sha256').update(readFileSync(file)).digest('hex'),PINNED_APP_SOURCES['packages/provisioning/src/node-enrollment.ts']);
if(!process.env.MNEBYVPN_NODE_ENROLLMENT_SOURCE)assert.equal(createHash('sha256').update(readFileSync('app-source/apps/service/src/awg-controller-delivery-worker.ts')).digest('hex'),PINNED_APP_SOURCES['apps/service/src/awg-controller-delivery-worker.ts']);
const digest=x=>createHash('sha256').update(x).digest('hex');
const hostKey=Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),Buffer.alloc(32,42)]);
const sshKey=Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),Buffer.alloc(32,79)]);
const hostFingerprint='SHA256:'+createHash('sha256').update(hostKey).digest('base64').replace(/=+$/,'');
const kp=()=>generateKeyPairSync('ed25519');
function fixture(country='fi'){
  const node=kp(),controller=kp();const pub=k=>k.publicKey.export({type:'spki',format:'der'});
  const nodeId='rebuild-'+country+'-abc123',host=nodeId+'.mnebyvpn.site';
  const target={schema_version:1,country,node_id:nodeId,ssh_ipv4:'8.8.4.4',stage_hostname:host,host_key_fingerprint:hostFingerprint,awg_pool:'10.73.93.0/24',approved_for_staging:true,subscriber_publication_allowed:false};
  const trust={schema_version:1,node_id:nodeId,stage_hostname:host,node_public_sha256:digest(pub(node)),controller_public_spki:pub(controller).toString('base64'),controller_public_sha256:digest(pub(controller)),enrollment_ssh_public:'ssh-ed25519 '+sshKey.toString('base64'),enrollment_ssh_sha256:digest(sshKey),approved_for_enrollment_stage:true,subscriber_publication_allowed:false};
  const binding=targetTrust(target,trust);
  const config={nodeSpkiFile:'/node',knownHostsFile:'/known',sshIdentityFile:'/key'};
  const known=host+' ssh-ed25519 '+hostKey.toString('base64')+'\n';
  const read=path=>path==='/node'?pub(node):Buffer.from(known);
  const now=()=>new Date('2027-01-01T07:52:00.000Z');
  const state={begin:0,complete:0,calls:[]};
  const contract={...app,async beginNodeEnrollment(db,request,key){state.begin++;const challenge={...request,challengeId:'11111111-2222-4333-8444-555555555555',nonce:Buffer.alloc(32,7).toString('base64url'),expiresAt:new Date(now().getTime()+5*60*1000)};return {...challenge,controllerSignature:sign(null,app.enrollmentControllerChallengeMessage(challenge),key).toString('base64url')};},async completeNodeEnrollment(db,proof){assert.equal(app.verifyNodeEnrollmentProof(proof),true);state.complete++;return {nodeId:proof.nodeId,state:'testing'}}};
  function runner(binary,args,options){state.calls.push(binary);if(binary==='/usr/bin/ssh-keygen')return {status:0,stdout:trust.enrollment_ssh_public+'\n'};assert.equal(binary,'/usr/bin/ssh');assert.equal(args.at(-1),'false');const request=JSON.parse(options.input);request.expiresAt=new Date(request.expiresAt);assert.ok(request.expiresAt<=new Date(now().getTime()+3*60*1000));assert.ok(verify(null,app.enrollmentControllerChallengeMessage(request),controller.publicKey,Buffer.from(request.controllerSignature,'base64url')));const proof={challengeId:request.challengeId,nodeId:request.nodeId,endpointHost:request.endpointHost,nonce:request.nonce,publicSpki:request.publicSpki};proof.signature=sign(null,app.enrollmentChallengeMessage(proof),node.privateKey).toString('base64url');return {status:0,stdout:JSON.stringify(proof,Object.keys(proof).sort())+'\n'}}
  return {target,trust,binding,config,node,controller,contract,state,runner,read,now,known};
}

test('uses actual application Ed25519 transcript for FI and DE, one challenge and one consume',async()=>{
  for(const country of ['fi','de']){const f=fixture(country);const response=await enroll(f.binding,f.config,{},f.controller.privateKey,f.contract,{read:f.read,runner:f.runner,now:f.now});assert.deepEqual(response,{nodeId:f.target.node_id,state:'testing',published:false});assert.equal(f.state.begin,1);assert.equal(f.state.complete,1);assert.deepEqual(f.state.calls,['/usr/bin/ssh-keygen','/usr/bin/ssh']);}
});
test('rejects old hosts, unpinned keys, wrong aliases and changed private-SSH identity before DB',async()=>{
  const f=fixture();for(const ip of ['217.11.167.91','89.125.90.101','188.120.254.223','127.0.0.1'])assert.throws(()=>targetTrust({...f.target,ssh_ipv4:ip},f.trust));assert.throws(()=>checkedKnownHost(f.known.replace(f.binding.host,'fi.mnebyvpn.site'),f.binding));assert.throws(()=>checkedKnownHost(f.known+f.known,f.binding));assert.equal(sshArgs(f.binding,f.config).at(-1),'false');
  await assert.rejects(enroll(f.binding,f.config,{},kp().privateKey,f.contract,{read:f.read,runner:f.runner,now:f.now}));assert.equal(f.state.begin,0);await assert.rejects(enroll(f.binding,f.config,{},f.controller.privateKey,f.contract,{read:f.read,runner:()=>({status:0,stdout:'ssh-ed25519 '+hostKey.toString('base64')+'\n'}),now:f.now}));assert.equal(f.state.begin,0);
});
test('invalid remote proof does not consume or retry a challenge',async()=>{
  const f=fixture();let tries=0;await assert.rejects(enroll(f.binding,f.config,{},f.controller.privateKey,f.contract,{read:f.read,now:f.now,runner:(bin,args,opts)=>{const response=f.runner(bin,args,opts);if(bin!=='/usr/bin/ssh')return response;tries++;const p=JSON.parse(response.stdout);p.nodeId='fi-test-01';return {status:0,stdout:JSON.stringify(p,Object.keys(p).sort())+'\n'}}}));assert.equal(f.state.begin,1);assert.equal(f.state.complete,0);assert.equal(tries,1);
});

test('real application transaction code: approved inventory, single challenge consumption, no publication',async()=>{
  const f=fixture();const calls=[];let nonceHash=null,challengeId=null,consumed=false;
  const pub=f.node.publicKey.export({type:'spki',format:'der'}).toString('base64url');
  const row={node_id:f.binding.nodeId,endpoint_host:f.binding.host,identity_public_spki:pub,status:'approved'};
  const client={async query(sql,args=[]){calls.push(sql);if(sql==='BEGIN'||sql==='COMMIT'||sql==='ROLLBACK')return {rows:[]};
    if(sql.startsWith('SELECT endpoint_host'))return {rows:[row]};
    if(sql.startsWith('SELECT 1 FROM vpn_node_enrollment_challenges'))return {rowCount:0};
    if(sql.startsWith('WITH stamp')){challengeId=args[0];nonceHash=args[2];return {rows:[{expires_at:new Date(f.now().getTime()+5*60*1000)}]};}
    if(sql.startsWith('SELECT i.node_id')){assert.equal(args[0],challengeId);return {rows:[{...row,nonce_sha256:nonceHash,consumed_at:consumed?new Date():null,valid:true}]};}
    if(sql.startsWith('UPDATE vpn_node_enrollment_challenges')){assert.equal(args[0],challengeId);assert.equal(consumed,false);consumed=true;return {rowCount:1};}
    if(sql.startsWith('UPDATE vpn_node_enrollment_inventory')){assert.equal(args[0],row.node_id);assert.equal(row.status,'approved');row.status='enrolled';return {rowCount:1};}
    throw Error('Unexpected query');},release(){}};
  const db={async connect(){return client}};
  const result=await enroll(f.binding,f.config,db,f.controller.privateKey,app,{read:f.read,runner:f.runner,now:f.now});
  assert.deepEqual(result,{nodeId:f.binding.nodeId,state:'testing',published:false});assert.equal(row.status,'enrolled');assert.equal(consumed,true);assert.equal(calls.filter(x=>x==='COMMIT').length,2);assert.ok(calls.every(x=>!x.includes('subscriber')&&!x.includes('entitlement')&&!x.includes('vpn_nodes')));
});
