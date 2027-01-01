import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,verify,randomUUID} from 'node:crypto';
import {deliveryBinding,commandPayload,receiptPayload,profileRequestPayload,profileResponsePayload,deliver} from '../controller_awg_canary.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const spki=k=>k.export({type:'spki',format:'der'});
const blob=k=>Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),spki(k).subarray(12)]);
const ssh=b=>'ssh-ed25519 '+b.toString('base64');
function fixture(region='fi'){
  const node=generateKeyPairSync('ed25519'),controller=generateKeyPairSync('ed25519');
  const enrollment=blob(generateKeyPairSync('ed25519').publicKey),delivery=blob(generateKeyPairSync('ed25519').publicKey),host=blob(generateKeyPairSync('ed25519').publicKey);
  const nodePublic=spki(node.publicKey),ctlPublic=spki(controller.publicKey),peer=spki(generateKeyPairSync('x25519').publicKey).subarray(12);
  const node_id='rebuild-'+region+'-test01',stage_hostname=node_id+'.mnebyvpn.site';
  const target={schema_version:1,country:region,node_id,stage_hostname,ssh_ipv4:'8.8.4.4',
    host_key_fingerprint:'SHA256:'+createHash('sha256').update(host).digest('base64').replace(/=+$/,''),
    awg_pool:'10.73.93.0/24',approved_for_staging:true,subscriber_publication_allowed:false};
  const trust={schema_version:1,node_id,stage_hostname,node_public_sha256:sha(nodePublic),
    controller_public_spki:ctlPublic.toString('base64'),controller_public_sha256:sha(ctlPublic),
    enrollment_ssh_public:ssh(enrollment),enrollment_ssh_sha256:sha(enrollment),approved_for_enrollment_stage:true,subscriber_publication_allowed:false};
  const record={schema_version:1,node_id,stage_hostname,delivery_ssh_public:ssh(delivery),delivery_ssh_sha256:sha(delivery),
    synthetic_entitlement_id:randomUUID(),synthetic_peer_sha256:sha(peer),approved_for_synthetic_delivery:true,subscriber_publication_allowed:false};
  const cfg={target,trust,delivery:record,knownHostsFile:'/mock/known_hosts',sshIdentityFile:'/mock/key',clientPublicKey:peer.toString('base64')};
  const read=path=>{assert.equal(path,cfg.knownHostsFile);return Buffer.from(stage_hostname+' '+ssh(host)+'\n');};
  const calls=[];
  const db={connect:async()=>({query:async(q,args)=>{calls.push([q,args]);return {rows:q.includes('inventory')?[{status:'enrolled',endpoint_host:stage_hostname,identity_public_spki:nodePublic.toString('base64url')}]:[]};},release:()=>{}})};
  const now=()=>new Date('2027-01-01T09:10:00.000Z');
  let failReceipt=false,existing=false;
  const transport=[];
  function runner(cmd,args,opt){
    if(cmd==='/usr/bin/ssh-keygen')return{status:0,stdout:ssh(delivery)+'\n'};
    assert.equal(cmd,'/usr/bin/ssh');assert(args.includes('StrictHostKeyChecking=yes'));assert(args.includes('HostName='+target.ssh_ipv4));assert.equal(args.at(-1),'false');
    transport.push(opt.input);
    if(opt.input.startsWith('MNEBYVPN_'))return{status:0,stdout:JSON.stringify({node_id,active:true,synthetic_channel:true,published:false})+'\n'};
    const c=JSON.parse(opt.input);
    if(c.schemaVersion===1&&c.peerSha256){
      assert(verify(null,profileRequestPayload(c),controller.publicKey,Buffer.from(c.signature,'base64url')));
      const m={schemaVersion:1,nodeId:node_id,requestSha256:sha(profileRequestPayload(c)),entitlementId:c.entitlementId,peerSha256:c.peerSha256,clientIpv4:'10.73.93.253',
        hostname:stage_hostname,port:51821,serverPublicKey:Buffer.alloc(32,2).toString('base64'),headerKey:Buffer.alloc(32,3).toString('base64'),runtimeApprovalSha256:'a'.repeat(64)};
      m.signature=sign(null,profileResponsePayload(m),node.privateKey).toString('base64url');
      if(failReceipt)m.peerSha256='b'.repeat(64);
      return{status:0,stdout:JSON.stringify(m)+'\n'};
    }
    assert(verify(null,commandPayload(c),controller.publicKey,Buffer.from(c.signature,'base64url')));
    assert.equal(c.entitlementId,record.synthetic_entitlement_id);assert.equal(c.clientIpv4,'10.73.93.253');
    const receipt={nodeId:c.nodeId,op:c.op,entitlementId:c.entitlementId,revision:c.revision,
                   commandSha256:sha(commandPayload(c)),appliedAt:now().toISOString(),nonce:'a'.repeat(64)};
    receipt.signature=sign(null,receiptPayload(receipt),node.privateKey).toString('base64url');
    if(failReceipt)receipt.revision++;
    return{status:0,stdout:JSON.stringify({node_id,applied:true,published:false,node_receipt:receipt})+'\n'};
  }
  return {cfg,read,db,calls,transport,runner,nodePublic,controller,now,failReceipt:()=>{failReceipt=true;}};
}
test('signed synthetic grant/revoke pinned SSH and read-only noncustomer identity',async()=>{
  for(const region of ['fi','de']){
    const f=fixture(region);
    const result=await deliver(f.cfg,f.nodePublic,f.controller.privateKey,f.db,'grant',1,{read:f.read,runner:f.runner,now:f.now});
    assert.equal(result.verifiedReceipt,true);assert.equal(result.published,false);
    assert.equal(JSON.parse(f.transport.at(-1)).expiresAt,'2027-01-01T09:12:00.000Z');
    await deliver(f.cfg,f.nodePublic,f.controller.privateKey,f.db,'revoke',2,{read:f.read,runner:f.runner,now:f.now});
    assert.equal(JSON.parse(f.transport.at(-1)).expiresAt,null);
    assert(f.calls.every(([q])=>/^(BEGIN READ ONLY|SELECT|COMMIT)/.test(q)));
  }
});
test('reject existing entitlement, wrong delivery key and altered receipt',async()=>{
  const f=fixture();
  assert.throws(()=>deliveryBinding({...f.cfg,delivery:{...f.cfg.delivery,delivery_ssh_public:f.cfg.trust.enrollment_ssh_public,delivery_ssh_sha256:f.cfg.trust.enrollment_ssh_sha256}},f.nodePublic));
  const existing={connect:async()=>({query:async(q)=>({rows:q.startsWith('SELECT')?[{id:'real'}]:[]}),release:()=>{}})};
  await assert.rejects(deliver(f.cfg,f.nodePublic,f.controller.privateKey,existing,'grant',1,{read:f.read,runner:f.runner,now:f.now}));
  assert.equal(f.transport.length,0);
  f.failReceipt();
  await assert.rejects(deliver(f.cfg,f.nodePublic,f.controller.privateKey,f.db,'grant',1,{read:f.read,runner:f.runner,now:f.now}));
});

test('signed profile material is restricted to reviewed synthetic identity',async()=>{
  const f=fixture();
  const result=await deliver(f.cfg,f.nodePublic,f.controller.privateKey,f.db,'profile',1,{read:f.read,runner:f.runner,now:f.now});
  assert.equal(result.published,false);assert.equal(result.protectedProfile.peerSha256,f.cfg.delivery.synthetic_peer_sha256);
  assert.equal(result.protectedProfile.clientIpv4,'10.73.93.253');
  assert.ok(!('serverPrivateKey' in result.protectedProfile));
  f.failReceipt();
  await assert.rejects(deliver(f.cfg,f.nodePublic,f.controller.privateKey,f.db,'profile',1,{read:f.read,runner:f.runner,now:f.now}));
});
