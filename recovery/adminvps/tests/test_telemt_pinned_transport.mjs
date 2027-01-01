import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtemp,chmod,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';

test('actual pinned application transport over private Unix socket creates, verifies and revokes synthetic user',{timeout:30000},async()=>{
  const folder=await mkdtemp(join(tmpdir(),'telemt-abi-')), socket=join(folder,'test.sock');
  let user=null, badAuth=0;
  const token='a'.repeat(64);
  const server=createServer(async(req,res)=>{
    res.setHeader('Content-Type','application/json');
    const answer=(status,data)=>{res.statusCode=status;res.end(JSON.stringify(data));};
    if(req.headers.authorization!=='Bearer '+token){
      badAuth++;
      return answer(401,{ok:false});
    }
    if(req.method==='GET'){
      if(user===null)return answer(404,{ok:false});
      return answer(200,{ok:true,data:user});
    }
    if(req.method==='POST'&&req.url==='/v1/users'){
      const chunks=[];
      for await(const part of req)chunks.push(part);
      const body=JSON.parse(Buffer.concat(chunks));
      assert.match(body.username,/^dns_[a-f0-9]{24}$/);
      assert.match(body.secret,/^[a-f0-9]{32}$/);
      user={username:body.username,enabled:true,in_runtime:true,expiration_rfc3339:body.expiration_rfc3339};
      return answer(201,{ok:true,data:{user,secret:body.secret}});
    }
    if(req.method==='POST'&&req.url==='/v1/users/'+user?.username+'/disable'){
      user={...user,enabled:false,in_runtime:false};
      return answer(200,{ok:true,data:user});
    }
    return answer(500,{ok:false});
  });
  try {
    server.listen(socket);
    await once(server,'listening');
    await chmod(socket,0o600);
    const child=spawn(process.execPath,['--experimental-strip-types',
      new URL('../controller_telemt_canary_cli.mjs',import.meta.url).pathname],
      {env:{...process.env,CANARY_TELEMT_TOKEN:token,CANARY_TELEMT_SOCKET:socket},stdio:['ignore','pipe','pipe']});
    let stdout='',stderr='';
    child.stdout.on('data',part=>stdout+=part);child.stderr.on('data',part=>stderr+=part);
    const [code]=await once(child,'close');
    assert.equal(code,0,stderr);
    assert.equal(badAuth,1);
    assert.equal(user?.enabled,false);
    assert.deepEqual(JSON.parse(stdout),{synthetic_create:true,expiration_verified:true,synthetic_revoke:true,
      customer_publication:false,wrong_authorization_rejected:true});
  }finally{
    server.close();
    await rm(folder,{recursive:true,force:true});
  }
});
