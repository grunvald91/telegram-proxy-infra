import test from 'node:test';
import assert from 'node:assert/strict';
import {exerciseSyntheticTelemt} from '../controller_telemt_canary.mjs';

function fake({collision=false,unverified=false,throwCreate=false,refuseRevoke=false}={}){
  let user=collision?{}:null;
  const calls=[];
  return {calls, async get(){return user}, async ensure(username,secret,expiresAt){
    calls.push('ensure');
    assert.match(username,/^dns_[a-f0-9]{24}$/);
    assert.match(secret,/^[a-f0-9]{32}$/);
    user={username,enabled:true,in_runtime:!unverified,expiration_rfc3339:expiresAt.toISOString()};
    if(throwCreate)throw Error('create timeout');
    return true;
  },async disable(username){
    calls.push('disable');
    if(refuseRevoke)return false;
    if(user)user={...user,enabled:false};
    return true;
  }};
}
test('synthetic expiry and revoke confirmed; no credentials returned',async()=>{
  const admin=fake();
  assert.deepEqual(await exerciseSyntheticTelemt(admin),{synthetic_create:true,expiration_verified:true,synthetic_revoke:true,customer_publication:false});
  assert.deepEqual(admin.calls,['ensure','disable']);
});
test('cleanup attempted after ambiguous create or unverified runtime',async()=>{
  for(const mode of [{throwCreate:true},{unverified:true}]){
    const admin=fake(mode);
    await assert.rejects(exerciseSyntheticTelemt(admin));
    assert.deepEqual(admin.calls,['ensure','disable']);
  }
});
test('reject preexisting identity without revoking; fail on unconfirmed cleanup',async()=>{
  const collision=fake({collision:true});
  await assert.rejects(exerciseSyntheticTelemt(collision));
  assert.deepEqual(collision.calls,[]);
  await assert.rejects(exerciseSyntheticTelemt(fake({refuseRevoke:true})),/revoke unconfirmed/);
});
